//! One selection and serialization path for the CLI and viz.
use super::{cli::clean, workbench::field};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

fn safe_field(value: &Value) -> String {
    clean(value.as_str().unwrap_or_default())
}

fn xml(value: &Value) -> String {
    safe_field(value)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
        .replace(['\u{fffe}', '\u{ffff}'], " ")
}

fn markdown(value: &Value) -> String {
    xml(value)
        .replace('[', "&#91;")
        .replace(']', "&#93;")
        .replace('*', "&#42;")
        .replace('_', "&#95;")
        .replace('~', "&#126;")
        .replace('`', "&#96;")
        .replace('\\', "&#92;")
}

pub(super) fn junit(result: &Value) -> Result<String> {
    use std::fmt::Write;

    let checks = result["checks"].as_array().context("Missing checks")?;
    let count = |kind: &str| checks.iter().filter(|c| c["verdict"] == kind).count();
    let mut report = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuite name=\"RustScope\" tests=\"{}\" failures=\"{}\" skipped=\"{}\" errors=\"0\">\n",
        checks.len(),
        count("fail"),
        count("insufficient_evidence")
    );
    for check in checks {
        write!(
            report,
            "  <testcase classname=\"{}\" name=\"{}\"",
            xml(&check["rule_id"]),
            xml(&check["id"])
        )?;
        match check["verdict"].as_str() {
            Some("fail") => writeln!(
                report,
                "><failure message=\"{}\">{}</failure></testcase>",
                xml(&check["reason"]),
                xml(&check["fix"])
            )?,
            Some("insufficient_evidence") => writeln!(
                report,
                "><skipped message=\"{}\"/></testcase>",
                xml(&check["reason"])
            )?,
            _ => writeln!(report, "/>")?,
        }
    }
    report.push_str("</testsuite>\n");
    Ok(report)
}

fn control(rule: &str) -> &'static str {
    match rule {
        "A01-01" => "Route authorization",
        "A02-02" => "HTTPS headers HSTS",
        "A04-04" => "TLS policy",
        "A04-URL" => "HTTPS certificate",
        "A05-01" => "Query parameter binding",
        "A07-07" => "Session cookie policy",
        "A07-URL" => "Response cookie flags",
        "A09-01" => "Sign-in audit",
        _ => "Other",
    }
}

pub(super) fn select(view: &Value, input: &Value) -> Result<Vec<Value>> {
    let result = &view["result"];
    let filters = &input["filters"];
    let search = field(filters, "search").map(str::to_lowercase);
    let ids = input["check_ids"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect::<BTreeSet<_>>());
    let changes = view["diff"]["changes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| Some((c["id"].as_str()?, c)))
        .collect::<BTreeMap<_, _>>();
    let advice = result["review"]["advice"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| Some((c["id"].as_str()?, &c["advice"])))
        .collect::<BTreeMap<_, _>>();
    let mut rows = vec![];
    let missing = changes
        .values()
        .filter(|c| c["after"].is_null())
        .map(|c| (&c["before"], true));
    for (check, missing) in result["checks"]
        .as_array()
        .context("Select a completed run")?
        .iter()
        .map(|c| (c, false))
        .chain(missing)
    {
        let id = check["id"].as_str().context("Missing check ID")?;
        if ids.as_ref().is_some_and(|keys| !keys.contains(id)) {
            continue;
        }
        let mut row = check.clone();
        if missing {
            row["verdict"] = json!("insufficient_evidence");
            row["reason"] = json!("candidate_control_missing");
            row["observed"] = Value::Null;
            row["evidence_refs"] = json!([]);
            row["observation_ref"] = Value::Null;
            row["captured_at"] = Value::Null;
        }
        let delta = changes.get(id).copied().unwrap_or(&Value::Null);
        let life = &view["lifecycle"][id];
        row["change"] = delta["status"].clone();
        row["change_reason"] = delta["reason"].clone();
        row["trend"] = delta["trend"].clone();
        row["delta"] = delta["delta"].clone();
        row["status"] = life["status"].clone();
        row["decision"] = json!(field(life, "decision").unwrap_or("unreviewed"));
        row["reviews"] = view["reviews"][id].clone();
        row["advice"] = advice.get(id).copied().cloned().unwrap_or(Value::Null);
        row["control"] = json!(control(field(check, "rule_id").unwrap_or_default()));
        if [
            "verdict", "change", "severity", "decision", "status", "rule",
        ]
        .iter()
        .any(|&key| {
            field(filters, key)
                .is_some_and(|v| row[if key == "rule" { "rule_id" } else { key }] != v)
        }) {
            continue;
        }
        if let Some(text) = &search {
            let haystack = format!("{row} {delta}").to_lowercase();
            if !haystack.contains(text) && !haystack.replace('_', " ").contains(text) {
                continue;
            }
        }
        rows.push(row);
    }
    Ok(rows)
}

fn csv(value: &str) -> String {
    let safe = clean(value);
    let prefix = if safe.trim_start().starts_with(['=', '+', '-', '@']) {
        "'"
    } else {
        ""
    };
    format!("\"{prefix}{}\"", safe.replace('"', "\"\""))
}

pub(super) fn render(view: &Value, rows: Vec<Value>, fmt: &str) -> Result<String> {
    use std::fmt::Write;
    let report = &view["result"];
    let count = |key, value| rows.iter().filter(|row| row[key] == value).count();
    let summary = json!({
        "selected": rows.len(),
        "failures": count("verdict", "fail"),
        "not_assessed": count("verdict", "insufficient_evidence"),
        "verified_fixed": count("change", "verified_fixed"),
        "regressions": count("trend", "regression"),
        "not_comparable": count("change", "not_comparable"),
    });
    let actions = if matches!(fmt, "json" | "html" | "markdown") && view["actions"].is_array() {
        let mut selected = report.clone();
        selected["checks"] = json!(&rows);
        crate::evidence::next(&selected)?
    } else {
        json!([])
    };
    let identity = if report["environment"] == "url" {
        "capture"
    } else {
        "build"
    };
    let title = format!(
        "RustScope · {} · {} · {identity} {}",
        safe_field(&report["project"]),
        safe_field(&report["environment"]),
        safe_field(&report["build_id"])
    );
    let columns = [
        "id",
        "control",
        "verdict",
        "severity",
        "status",
        "change",
        "change_reason",
        "trend",
        "delta",
        "decision",
        "reason",
        "expected",
        "observed",
        "evidence_refs",
        "fix",
        "verify",
        "artifact",
        "location",
        "job",
        "advice",
        "reviews",
    ];
    let content = match fmt {
        "json" => {
            serde_json::to_string_pretty(
                &json!({"schema_version":1,"project":report["project"],"environment":report["environment"],"build_id":report["build_id"],"revision":report["revision"],"source":report["source"],"baseline_build_id":view["baseline"]["build_id"],"run_gate":report["gate"],"summary":summary,"actions":actions,"selected_checks":rows}),
            )? + "\n"
        }
        "junit" => junit(&json!({"checks":rows}))?,
        "csv" => {
            let mut out = columns.join(",") + "\r\n";
            for row in &rows {
                out.push_str(
                    &columns
                        .iter()
                        .map(|key| {
                            let cell = &row[*key];
                            if cell.is_null() {
                                String::new()
                            } else if let Some(v) = cell.as_str() {
                                csv(v)
                            } else {
                                csv(&cell.to_string())
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(","),
                );
                out.push_str("\r\n");
            }
            out
        }
        "markdown" | "html" => {
            let html = fmt == "html";
            let escape = if html { xml } else { markdown };
            let escaped = escape(&json!(title));
            let mut out = if html {
                format!(
                    "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>{escaped}</title><style>body{{font:16px/1.55 system-ui;color:#112942;background:#f4f7fc;max-width:960px;margin:auto;padding:3vw}}article{{border:1px solid #cad8e8;border-radius:10px;background:white;padding:1em;margin:1em 0}}dd,h2{{overflow-wrap:anywhere}}dt{{font-weight:bold;color:#315783}}</style><h1>{escaped}</h1>"
                )
            } else {
                format!("# {escaped}\n\n")
            };
            let summary_text = format!(
                "{} selected, {} failing, {} not assessed, {} verified fixed, {} regressions, {} not comparable.",
                summary["selected"],
                summary["failures"],
                summary["not_assessed"],
                summary["verified_fixed"],
                summary["regressions"],
                summary["not_comparable"],
            );
            if html {
                writeln!(out, "<p>{summary_text}</p>")?;
            } else {
                writeln!(out, "{summary_text}\n")?;
            }
            for row in rows {
                let name = escape(&row["id"]);
                if html {
                    write!(out, "<article><h2>{name}</h2><dl>")?;
                } else {
                    writeln!(out, "## <code>{name}</code>\n")?;
                }
                for key in &columns[1..] {
                    let cell = &row[*key];
                    if cell.is_null() || cell == "" {
                        continue;
                    }
                    let value = escape(&json!(
                        cell.as_str()
                            .map(str::to_owned)
                            .unwrap_or_else(|| cell.to_string())
                    ));
                    let label = key.replace('_', " ");
                    if html {
                        write!(out, "<dt>{label}</dt><dd>{value}</dd>")?;
                    } else {
                        writeln!(out, "- **{label}** <code>{value}</code>")?;
                    }
                }
                if html {
                    out.push_str("</dl></article>");
                }
                out.push('\n');
            }
            if let Some(actions) = actions.as_array().filter(|actions| !actions.is_empty()) {
                if html {
                    out.push_str("<h2>Suggested actions</h2><ul>");
                } else {
                    out.push_str("## Suggested actions\n\n");
                }
                for action in actions {
                    let change = escape(&action["change"]);
                    let basis = escape(&action["basis"]);
                    let checks = escape(&json!(action["check_ids"].to_string()));
                    let verify = escape(&action["verification"]["requires"]);
                    let example = escape(&action["example"]);
                    if html {
                        writeln!(
                            out,
                            "<li><strong>{change}</strong> ({basis}) <code>{checks}</code><p>{verify}</p><p>{example}</p></li>"
                        )?;
                    } else {
                        writeln!(
                            out,
                            "- **{change}** ({basis}) <code>{checks}</code>\n  {verify}\n  {example}"
                        )?;
                    }
                }
                if html {
                    out.push_str("</ul>");
                }
            }
            if html {
                out.push_str("</html>\n");
            }
            out
        }
        _ => bail!("Choose json, csv, html, markdown or junit"),
    };
    Ok(content)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn spreadsheet_cells_and_html_are_inert() {
        assert_eq!(csv(" =1"), "\"' =1\"");
        let html = render(
            &json!({"result":{"project":"<script>"}}),
            vec![json!({"id":"<img>","observed":"<iframe>"})],
            "html",
        )
        .unwrap();
        assert!(
            !html.contains("<script>") && !html.contains("<iframe>") && !html.contains("<img>")
        );
    }

    #[test]
    fn selected_changes_and_summary_are_exported_safely() {
        let view = json!({
            "result": {
                "project": "![canary](https://invalid.test/x)",
                "checks": [
                    {"id":"chosen","verdict":"fail","reason":"<iframe>"},
                    {"id":"other","verdict":"pass"},
                ],
            },
            "diff": {"changes": [{
                "id":"chosen","status":"persistent","trend":"regression",
                "delta":{"before":31536000,"after":60,"unit":"seconds"},
                "after":{"id":"chosen"},
            }]},
        });
        let rows = select(&view, &json!({"check_ids":["chosen"]})).unwrap();
        let json: Value =
            serde_json::from_str(&render(&view, rows.clone(), "json").unwrap()).unwrap();
        assert_eq!(json["summary"]["regressions"], 1);
        assert_eq!(json["selected_checks"].as_array().unwrap().len(), 1);
        assert_eq!(json["selected_checks"][0]["delta"]["before"], 31536000);
        for format in ["html", "markdown"] {
            let text = render(&view, rows.clone(), format).unwrap();
            assert!(text.contains("1 selected, 1 failing"));
            assert!(text.contains("31536000") && text.contains("regression"));
            assert!(!text.contains("<iframe>") && !text.contains("other"));
            if format == "markdown" {
                assert!(!text.contains("!["));
            }
        }
    }
}

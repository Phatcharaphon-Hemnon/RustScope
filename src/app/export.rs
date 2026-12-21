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
    let title = format!(
        "RustScope · {} · {} · build {}",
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
                &json!({"schema_version":1,"project":report["project"],"environment":report["environment"],"build_id":report["build_id"],"revision":report["revision"],"source":report["source"],"baseline_build_id":view["baseline"]["build_id"],"run_gate":report["gate"],"selected_checks":rows}),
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
            let escaped = xml(&json!(title));
            let mut out = if html {
                format!(
                    "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>{escaped}</title><style>body{{font:16px/1.55 system-ui;color:#112942;background:#f4f7fc;max-width:960px;margin:auto;padding:3vw}}article{{border:1px solid #cad8e8;border-radius:10px;background:white;padding:1em;margin:1em 0}}dd,h2{{overflow-wrap:anywhere}}dt{{font-weight:bold;color:#315783}}</style><h1>{escaped}</h1>"
                )
            } else {
                format!("# {escaped}\n\n")
            };
            for row in rows {
                let name = xml(&row["id"]);
                if html {
                    write!(out, "<article><h2>{name}</h2><dl>")?;
                } else {
                    writeln!(out, "## <code>{}</code>\n", name.replace('`', "&#96;"))?;
                }
                for key in &columns[1..] {
                    let cell = &row[*key];
                    if cell.is_null() || cell == "" {
                        continue;
                    }
                    let value = xml(&json!(
                        cell.as_str()
                            .map(str::to_owned)
                            .unwrap_or_else(|| cell.to_string())
                    ));
                    let label = key.replace('_', " ");
                    if html {
                        write!(out, "<dt>{label}</dt><dd>{value}</dd>")?;
                    } else {
                        writeln!(
                            out,
                            "- **{label}** <code>{}</code>",
                            value.replace('\x60', "&#96;")
                        )?;
                    }
                }
                if html {
                    out.push_str("</dl></article>");
                }
                out.push('\n');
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
}

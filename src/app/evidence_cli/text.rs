use super::{clean, compact_value, safe_field};
use crate::domain::SUPPORTED_OWASP_CATEGORIES;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
};

pub(super) fn label(code: &str) -> String {
    match code {
        "passing" => "Passing",
        "no_baseline_failure" => "The baseline showed no failure.",
        "no_failure" => "No failure was recorded.",
        "failure_persists" => "The current check still fails.",
        "fresh_evidence_satisfies_policy" => "Fresh evidence satisfies policy.",
        "regression" => "Regression",
        "pass" => "Passed",
        "fail" => "Failed",
        "insufficient_evidence" => "Not assessed",
        "new" => "New failure",
        "persistent" => "Still failing",
        "verified_fixed" => "Verified fixed",
        "not_comparable" => "Not comparable",
        "unchanged" => "Unchanged",
        "regressed" => "Regressed",
        "unverified" => "Unverified",
        "edit_setting" => "Edit setting",
        "inspect_source" => "Inspect source",
        "collect_evidence" => "Collect evidence",
        "confirmed" => "Confirmed",
        "false_positive" => "False positive",
        "accepted_risk" => "Accepted risk",
        "awaiting_verification" => "Awaiting verification",
        "reopen" => "Review reopened",
        "unreviewed" => "Unreviewed",
        "policy_satisfied" => "The captured evidence satisfies policy.",
        "policy_violation" => "The captured evidence violates policy.",
        "missing_capture" => "No capture was recorded for this control.",
        "response_context_missing" => "An older capture lacks response details. Repeat the check to establish a baseline.",
        "response_status_changed" => "The HTTP status changed. Confirm the same page was returned.",
        "response_kind_changed" => "The response type changed. Check that the same page was returned.",
        "fresh_evidence_required" => "Repeat the check with fresh evidence.",
        "effective_policy_changed" => "The checks used different policies.",
        "candidate_control_missing" => "The current run lacks a matching control.",
        "candidate_insufficient_evidence" => "The current run lacks fresh, complete evidence.",
        "endpoint_changed" => "These captures cover different endpoints.",
        "rule_version_changed" => "The rule changed between these runs.",
        "stale_capture" => "The available capture is from a different build or revision.",
        "ambiguous_capture" => "The available captures do not identify one current record.",
        "incomplete_or_unsupported_capture" => "The current capture is incomplete or uses an unsupported format.",
        "no_https_response" => "No HTTPS response was captured.",
        "no_set_cookie_in_response" => "The captured response did not include a Set-Cookie header.",
        "unreadable_set_cookie" => "At least one Set-Cookie header could not be read.",
        "visible_cookie_missing_secure" => "At least one cookie in this response lacked Secure.",
        "visible_cookies_have_secure" => "The response cookies captured for this endpoint have the Secure flag.",
        "missing_route_role_policy_and_ci_assertion" => "Route and role policy, effective authorization settings, and CI assertions are missing.",
        "missing_query_metadata_and_parameter_binding_assertion" => "SQLx call-site metadata and a CI parameter binding assertion are missing.",
        "missing_signin_correlation_and_complete_audit_window" => "A completed sign-in correlation and a complete audit window are missing.",
        "observed_https_certificate_validated" => "The captured response passed certificate validation.",
        "https_certificate_rejected" => "The presented certificate failed validation.",
        "application" => "Application",
        "url" => "HTTPS",
        "open" => "Open",
        "control_not_declared_in_report" => "This report omits the control.",
        _ => return clean(code).replace('_', " "),
    }.to_owned()
}

fn endpoint_hash(id: &str) -> Option<&str> {
    let (rule, resource) = id.split_once('/')?;
    let hash = resource.strip_prefix("endpoint-")?;
    (!rule.is_empty() && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
        .then_some(hash)
}

pub(super) fn display_ids(ids: &[String]) -> BTreeMap<String, String> {
    let mut names = BTreeMap::new();
    for id in ids {
        names.insert(id.clone(), clean(id));
    }
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for id in names.keys() {
        if endpoint_hash(id).is_some() {
            groups
                .entry(id[..id.len() - 56].to_owned())
                .or_default()
                .push(id.clone());
        }
    }
    let mut reserved: BTreeSet<_> = names.values().cloned().collect();
    for group in groups.into_values() {
        for (index, id) in group.iter().enumerate() {
            let mut end = id.len() - 56;
            for other in [
                index.checked_sub(1).and_then(|i| group.get(i)),
                group.get(index + 1),
            ]
            .into_iter()
            .flatten()
            {
                while end < id.len() && id[..end] == other[..end] {
                    end += 1;
                }
            }
            while end < id.len() {
                let candidate = format!("{}…", clean(&id[..end]));
                if reserved.insert(candidate.clone()) {
                    names.insert(id.clone(), candidate);
                    break;
                }
                end += 1;
            }
        }
    }
    names
}

pub(super) fn comparison(out: &mut impl Write, diff: &Value) -> io::Result<()> {
    writeln!(
        out,
        "{} / {} / {} {} -> {}",
        safe_field(&diff["project"]),
        safe_field(&diff["environment"]),
        safe_field(&diff["kind"]),
        safe_field(&diff["before_build_id"]),
        safe_field(&diff["after_build_id"])
    )?;
    let counts = &diff["counts"];
    writeln!(
        out,
        "{} new  {} still failing  {} not comparable  {} verified fixed  {} unchanged",
        counts["new"],
        counts["persistent"],
        counts["not_comparable"],
        counts["verified_fixed"],
        counts["unchanged"]
    )?;
    writeln!(out)?;
    let mut rows: Vec<_> = diff["changes"].as_array().into_iter().flatten().collect();
    rows.sort_by_key(|row| match row["status"].as_str() {
        Some("new") => 0,
        Some("persistent") => 1,
        Some("not_comparable") => 2,
        Some("verified_fixed") => 3,
        _ => 4,
    });
    let ids: Vec<_> = rows.iter().map(|row| safe_field(&row["id"])).collect();
    let names = display_ids(&ids);
    for (row, id) in rows.into_iter().zip(ids) {
        print_change(out, row, "", &names[&id])?;
    }
    id_hint(out, &names)
}

pub(super) fn timeline(out: &mut impl Write, data: &Value) -> io::Result<()> {
    let runs = data["runs"].as_array().into_iter().flatten();
    let ids: Vec<_> = runs
        .clone()
        .flat_map(|run| run["changes"].as_array().into_iter().flatten())
        .map(|row| safe_field(&row["id"]))
        .collect();
    let names = display_ids(&ids);
    for run in runs {
        writeln!(
            out,
            "{} · {} {}",
            safe_field(&run["id"]),
            safe_field(&run["kind"]),
            safe_field(&run["build_id"])
        )?;
        for row in run["changes"].as_array().into_iter().flatten() {
            print_change(out, row, "  ", &names[&safe_field(&row["id"])])?;
        }
        let pending = run["pending"].as_array().map_or(0, Vec::len);
        writeln!(out, "  {pending} unresolved failure(s)")?;
    }
    id_hint(out, &names)
}

fn print_change(out: &mut impl Write, change: &Value, indent: &str, id: &str) -> io::Result<()> {
    let status = label(change["status"].as_str().unwrap_or_default());
    let rule = id.split('/').next().unwrap_or(id);
    let name = check_name(rule);
    write!(out, "{indent}{status:<15} {id}")?;
    if name != rule && indent.len() + 16 + id.chars().count() + 2 + name.len() <= 80 {
        write!(out, "  {name}")?;
    }
    writeln!(out)?;
    if let Some(trend) = change["trend"].as_str() {
        writeln!(out, "{indent}  {}", label(trend))?;
    }
    if let Some(reason) = change["reason"].as_str() {
        match reason {
            "no_failure" if change["status"] == "unchanged" => (),
            "failure_persists" if change["status"] == "persistent" => (),
            "fresh_evidence_satisfies_policy" if change["status"] == "verified_fixed" => (),
            _ => writeln!(out, "{indent}  {}", label(reason))?,
        }
    }
    let delta = &change["delta"];
    if delta.is_object() {
        let unit = match delta["unit"].as_str() {
            Some("cookies") => String::from("cookies with Secure"),
            _ => safe_field(&delta["unit"]),
        };
        writeln!(
            out,
            "{indent}  {} -> {} {unit}",
            compact_value(&delta["before"]),
            compact_value(&delta["after"])
        )?;
    }
    Ok(())
}

pub(super) fn coverage(out: &mut impl Write, data: &Value) -> io::Result<()> {
    for row in data["rows"].as_array().into_iter().flatten() {
        let category = safe_field(&row["category"]);
        let code = category.strip_suffix(":2025").unwrap_or(&category);
        let title = SUPPORTED_OWASP_CATEGORIES
            .iter()
            .find(|(id, _)| *id == code)
            .map_or("", |(_, name)| *name);
        let source = label(row["source"].as_str().unwrap_or_default());
        let verdict = label(row["verdict"].as_str().unwrap_or_default());
        writeln!(out, "{verdict:<14} {source:<12} {category}  {title}")?;
        for reason in row["missing"].as_array().into_iter().flatten() {
            writeln!(out, "  {}", label(reason.as_str().unwrap_or_default()))?;
        }
        guidance(out, "Next", &safe_field(&row["next_step"]))?;
    }
    Ok(())
}

pub(super) fn findings(out: &mut impl Write, rows: &[Value]) -> io::Result<()> {
    if rows.is_empty() {
        return writeln!(out, "No matching findings.");
    }
    let ids: Vec<_> = rows.iter().map(|row| safe_field(&row["id"])).collect();
    let names = display_ids(&ids);
    for (row, id) in rows.iter().zip(&ids) {
        let field = |key: &str| label(row[key].as_str().unwrap_or_default());
        writeln!(out, "{:<14} {}", field("verdict"), names[id])?;
        writeln!(out, "  {}  |  {}", field("status"), field("decision"))?;
        writeln!(out, "  {}", field("reason"))?;
    }
    id_hint(out, &names)
}

fn id_hint(out: &mut impl Write, names: &BTreeMap<String, String>) -> io::Result<()> {
    if names.iter().any(|(id, name)| id != name) {
        writeln!(out, "Use --format json for full check IDs.")?;
    }
    Ok(())
}

pub(super) fn check_name(rule: &str) -> &str {
    match rule {
        "A01-01" => "Route authorization",
        "A02-02" => "HTTPS headers (HSTS)",
        "A04-04" => "TLS transport",
        "A05-01" => "Query parameter binding",
        "A07-07" => "Session cookies",
        "A09-01" => "Sign-in audit",
        "A04-URL" => "HTTPS certificate",
        "A07-URL" => "Cookie Secure flag",
        _ => rule,
    }
}

fn guidance(out: &mut impl Write, title: &str, message: &str) -> io::Result<()> {
    let mut words = message.split_whitespace();
    let Some(first) = words.next() else {
        return Ok(());
    };
    let mut line = format!("  {title:<9} {first}");
    for word in words {
        if line.chars().count() + word.chars().count() >= 80 {
            writeln!(out, "{line}")?;
            line = format!("{:12}", "");
        } else {
            line.push(' ');
        }
        line.push_str(word);
    }
    writeln!(out, "{line}")
}

fn gate(out: &mut impl Write, gate: &Value, names: &BTreeMap<String, String>) -> io::Result<()> {
    let state = match gate["triggered"].as_bool() {
        None => return Ok(()),
        Some(true) => "blocked",
        Some(false) if gate["fail_on"].is_null() && gate["min_severity"].is_null() => "disabled",
        Some(false) => "satisfied",
    };
    writeln!(out, "Gate {state}")?;
    let display = |value: &Value| {
        let id = safe_field(value);
        names.get(&id).cloned().unwrap_or(id)
    };
    for trigger in gate["triggers"].as_array().into_iter().flatten() {
        let reason = match trigger["reason"].as_str() {
            Some("zero_evaluated_controls") => continue,
            Some("failed_check") => "Failed check".to_owned(),
            _ => label(&safe_field(&trigger["reason"])),
        };
        writeln!(out, "  {reason}  {}", display(&trigger["check_id"]))?;
    }
    for id in gate["unknown_severity_ids"]
        .as_array()
        .into_iter()
        .flatten()
    {
        writeln!(out, "  Unknown severity  {}", display(id))?;
    }
    Ok(())
}

pub(super) fn assessment(out: &mut impl Write, result: &Value) -> io::Result<()> {
    writeln!(
        out,
        "{} / {} / build {}    {} mode",
        safe_field(&result["project"]),
        safe_field(&result["environment"]),
        safe_field(&result["build_id"]),
        safe_field(&result["mode"])
    )?;
    let total = &result["coverage"]["total"];
    writeln!(
        out,
        "{} failed    {} not assessed    {} passed",
        total["fail"], total["insufficient_evidence"], total["pass"]
    )?;
    if total["pass"] == 0 && total["fail"] == 0 {
        writeln!(out, "No controls evaluated")?;
    }

    let mut checks: Vec<_> = result["checks"].as_array().into_iter().flatten().collect();
    checks.sort_by_key(|check| match check["verdict"].as_str() {
        Some("fail") => 0,
        Some("pass") => 2,
        _ => 1,
    });
    let ids: Vec<_> = checks
        .iter()
        .map(|check| safe_field(&check["id"]))
        .collect();
    let names = display_ids(&ids);
    gate(out, &result["gate"], &names)?;
    for check in &checks {
        if check["verdict"] == "pass" {
            continue;
        }
        let rule = safe_field(&check["rule_id"]);
        let category = safe_field(&check["category"]);
        let category = category.split(':').next().unwrap_or_default();
        let id = &names[&safe_field(&check["id"])];
        let resource = id.split_once('/').map_or(id.as_str(), |(_, name)| name);
        writeln!(
            out,
            "\n{:<12}  {category}  {:<22}  {resource}",
            label(&safe_field(&check["verdict"])),
            check_name(&rule)
        )?;
        guidance(out, "Reason", &label(&safe_field(&check["reason"])))?;
        match check["verdict"].as_str() {
            Some("fail") => guidance(out, "Fix", &safe_field(&check["fix"]))?,
            Some("insufficient_evidence") => {
                guidance(out, "Capture", &safe_field(&check["artifact"]))?;
                guidance(out, "Job", &safe_field(&check["job"]))?;
            }
            _ => continue,
        }
        guidance(out, "Verify", &safe_field(&check["verify"]))?;
    }

    writeln!(out, "\nCheck details")?;
    for (check, id) in checks.iter().zip(ids) {
        writeln!(
            out,
            "{}  {}  {} severity",
            label(&safe_field(&check["verdict"])),
            names[&id],
            safe_field(&check["severity"])
        )?;
        super::print_field(out, "Location", &check["location"])?;
        writeln!(
            out,
            "  Expected · {}",
            super::compact_value(&check["expected"])
        )?;
        let observed = if check["observed"].is_null() {
            "Unavailable".to_owned()
        } else {
            super::compact_value(&check["observed"])
        };
        writeln!(out, "  Observed · {observed}")?;
        if check["verdict"] == "pass" {
            guidance(out, "Reason", &label(&safe_field(&check["reason"])))?;
        }
    }
    id_hint(out, &names)
}

pub(super) fn actions(out: &mut impl Write, entries: &[Value]) -> io::Result<()> {
    if entries.is_empty() {
        return writeln!(out, "No matching actions.");
    }
    let ids: Vec<_> = entries
        .iter()
        .flat_map(|entry| entry["check_ids"].as_array().into_iter().flatten())
        .map(safe_field)
        .collect();
    let names = display_ids(&ids);
    for (index, action) in entries.iter().enumerate() {
        if index > 0 {
            writeln!(out)?;
        }
        writeln!(
            out,
            "{} ({})",
            label(&safe_field(&action["action"])),
            label(&safe_field(&action["basis"]))
        )?;
        guidance(out, "Change", &safe_field(&action["change"]))?;
        let location = safe_field(&action["location"]);
        if !location.is_empty() {
            writeln!(out, "  Location  {location}")?;
        }
        guidance(
            out,
            "Verify",
            &safe_field(&action["verification"]["requires"]),
        )?;
        guidance(out, "Example", &safe_field(&action["example"]))?;
        for id in action["check_ids"].as_array().into_iter().flatten() {
            writeln!(out, "  Check     {}", names[&safe_field(id)])?;
        }
    }
    id_hint(out, &names)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regression_is_one_change() {
        let diff = serde_json::json!({"counts":{"new":1,"persistent":0,"verified_fixed":0,"not_comparable":0,"unchanged":0},
        "changes":[{"id":"A07-URL/shop","status":"new","trend":"regression","reason":"no_baseline_failure"}]});
        let mut out = Vec::new();
        comparison(&mut out, &diff).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.matches("A07-URL/shop").count(), 1);
        assert_eq!(text.matches("1 new").count(), 1);
        assert!(text.contains("New failure") && text.contains("Regression"));
    }

    #[test]
    fn actions_preserve_spaces_in_locations_and_check_ids() {
        let mut output = Vec::new();
        actions(
            &mut output,
            &[serde_json::json!({
                "location":"deploy/orders  api.conf:3",
                "check_ids":["A02-02/orders  api","A02-02/orders api"]
            })],
        )
        .unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("Location  deploy/orders  api.conf:3"));
        assert!(text.contains("Check     A02-02/orders  api\n"));
        assert!(text.contains("Check     A02-02/orders api\n"));
    }

    #[test]
    fn shortened_ids_cover_gate_details_and_actions() {
        let id = format!("A07-URL/endpoint-{}", "a".repeat(64));
        let mut output = Vec::new();
        assessment(
            &mut output,
            &serde_json::json!({
                "gate":{"triggered":true,"triggers":[{"check_id":id,"reason":"failed_check"}]},
                "checks":[{"id":id,"verdict":"fail","rule_id":"A07-URL","category":"A07:2025"}]
            }),
        )
        .unwrap();
        actions(&mut output, &[serde_json::json!({"check_ids":[id]})]).unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(!text.contains(&id));
        assert_eq!(text.matches("A07-URL/endpoint-aaaaaaaa…").count(), 3);
        assert_eq!(text.matches("--format json").count(), 2);
    }

    #[test]
    fn labels_keep_unknowns_safe() {
        assert_eq!(label("insufficient_evidence"), "Not assessed");
        assert!(label("stale_capture").contains("different build or revision"));
        assert_eq!(label("future_code\x1b"), "future code ");
    }

    #[test]
    fn literal_endpoint_names_are_reserved() {
        let ids = [
            format!("A02-02/endpoint-abcdef01{}", "0".repeat(56)),
            "A02-02/endpoint-abcdef01…".to_owned(),
            "A02-02/endpoint-abcdef010…".to_owned(),
        ];
        let names = display_ids(&ids);
        assert_eq!(names[&ids[0]], "A02-02/endpoint-abcdef0100…");
        assert_eq!(names[&ids[1]], ids[1]);
        assert_eq!(names[&ids[2]], ids[2]);
    }

    #[test]
    fn endpoint_prefix_collision() {
        let ids = [
            format!("A02-02/endpoint-abcdef01{}", "0".repeat(56)),
            format!("A02-02/endpoint-abcdef01{}", "1".repeat(56)),
            "A02-02/accounts-https".to_owned(),
        ];
        let names = display_ids(&ids);
        assert_ne!(names[&ids[0]], names[&ids[1]]);
        assert_eq!(names[&ids[2]], ids[2]);
        assert_eq!(display_ids(&ids[..1])[&ids[0]], "A02-02/endpoint-abcdef01…");
    }
}

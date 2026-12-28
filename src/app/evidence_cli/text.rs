use super::{clean, safe_field};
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
        let step = safe_field(&row["next_step"]);
        if !step.is_empty() {
            writeln!(out, "  Next  {step}")?;
        }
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
    if ids.iter().any(|id| names[id] != *id) {
        writeln!(out, "Use --format json for full check IDs.")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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

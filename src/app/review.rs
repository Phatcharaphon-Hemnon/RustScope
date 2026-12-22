use crate::{evidence, llm};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{collections::BTreeSet, time::Duration};

fn validate(reply: Value, checks: &[&Value]) -> Result<Vec<Value>> {
    let items = reply["advice"].as_array().context("Missing advice")?;
    ensure!(items.len() == checks.len(), "Incomplete advice");
    let mut seen = BTreeSet::new();
    let mut advice = Vec::new();
    for item in items {
        let index = item["index"].as_u64().context("Missing reference")?;
        let check = checks
            .get(usize::try_from(index)?)
            .context("Unknown reference")?;
        ensure!(seen.insert(index), "Repeated reference");
        let text = item["advice"].as_str().context("Missing text")?.trim();
        ensure!(
            !text.is_empty() && text.len() <= 2048 && !text.chars().any(char::is_control),
            "Invalid advice"
        );
        advice.push(json!({"id":check["id"],"advice":text}));
    }
    Ok(advice)
}

fn actionable_checks(result: &Value) -> impl Iterator<Item = (&Value, &str, &'static str)> {
    result["checks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|check| {
            let gap = match check["verdict"].as_str()? {
                "insufficient_evidence" => true,
                "fail" => false,
                _ => return None,
            };
            let rule = check["rule_id"].as_str()?;
            Some((check, rule, remediation(rule, gap)?))
        })
}

fn remediation(rule: &str, gap: bool) -> Option<&'static str> {
    match (rule, gap) {
        ("A04-URL", _) => Some("Review the deployed certificate chain and endpoint identity."),
        ("A07-URL", false) => {
            Some("Review cookies set by this endpoint and apply Secure where required.")
        }
        ("A07-URL", true) => {
            Some("Capture fresh HTTPS response cookie flags or export redacted session evidence.")
        }
        _ => evidence::advice_guidance(rule, gap),
    }
}

pub(super) fn advice_context(result: &Value, comparison: Option<&Value>) -> Value {
    let rows = comparison.and_then(|data| data["changes"].as_array());
    let summaries: Vec<_> = actionable_checks(result)
        .map(|(check, rule, advice)| {
            let reason = check["reason"]
                .as_str()
                .filter(|reason| {
                    matches!(
                        *reason,
                        "policy_violation"
                            | "missing_capture"
                            | "stale_capture"
                            | "ambiguous_capture"
                            | "incomplete_or_unsupported_capture"
                            | "no_https_response"
                            | "https_certificate_rejected"
                            | "no_set_cookie_in_response"
                            | "visible_cookie_missing_secure"
                            | "unreadable_set_cookie"
                            | "missing_route_role_policy_and_ci_assertion"
                            | "missing_query_metadata_and_parameter_binding_assertion"
                            | "missing_signin_correlation_and_complete_audit_window"
                    )
                })
                .unwrap_or("unknown_reason");
            let change = rows.and_then(|rows| rows.iter().find(|item| item["id"] == check["id"]));
            let change_status = change.and_then(|item| match item["status"].as_str() {
                Some(status @ ("persistent" | "unchanged" | "new"))
                    if item["before"].is_object() && item["after"].is_object() =>
                {
                    Some(status)
                }
                _ => None,
            });
            let trend = change_status
                .filter(|status| {
                    *status == "new" && change.is_some_and(|item| item["trend"] == "regression")
                })
                .map(|_| "regression");
            json!({"rule":rule,"verdict":check["verdict"],
                "category":format!("{}:2025",&rule[..3]),"reason":reason,"remediation":advice,
                "change_status":change_status,"trend":trend})
        })
        .enumerate()
        .map(|(index, mut item)| {
            item["index"] = json!(index % 16);
            item
        })
        .collect();
    Value::Array(summaries)
}

pub(super) async fn advise(result: &mut Value, model: &str, comparison: Option<&Value>) {
    let checks: Vec<_> = actionable_checks(result)
        .map(|(check, _, _)| check)
        .collect();
    let Value::Array(summaries) = advice_context(result, comparison) else {
        unreachable!("advice_context returns indexed summaries")
    };
    let mut advice = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    for (batch, summaries) in checks.chunks(16).zip(summaries.chunks(16)) {
        let summaries = Value::Array(summaries.to_vec());
        let response = tokio::time::timeout_at(deadline, llm::local_review(model, &summaries))
            .await
            .context("Local review timed out")
            .and_then(|reply| validate(reply?, batch));
        match response {
            Ok(items) => advice.extend(items),
            Err(_) => {
                eprintln!(
                    "Local review unavailable or invalid. Check the Ollama model and loopback URL."
                );
                result["review"] = json!({"status":"unavailable","advisory":true,"advice":[]});
                return;
            }
        }
    }
    let status = if checks.is_empty() {
        "no_findings"
    } else {
        "completed"
    };
    result["review"] = json!({"status":status,"advisory":true,"model":model,"advice":advice});
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advice_must_reference_supplied_checks() {
        let check = json!({"id":"A02-02/shop"});
        let item = json!({"index":0,"advice":"Review the deployment policy."});
        assert_eq!(
            validate(json!({"advice":[item]}), &[&check]).unwrap()[0]["id"],
            check["id"]
        );
        assert!(validate(json!({"advice":[item,item]}), &[&check]).is_err());
        assert!(validate(json!({"advice":[item]}), &[]).is_err());
    }

    #[test]
    fn advice_context_keeps_only_catalog_text_and_compatible_labels() {
        let check = json!({
            "id":"A02-02/private-endpoint", "rule_id":"A02-02", "verdict":"fail",
            "category":"private", "reason":"private", "fix":"private",
            "resource":"private", "observed":{"secret":"private"},
        });
        let report = json!({"checks":[check]});
        let comparison = json!({"changes":[{
            "id":check["id"], "status":"new", "trend":"regression",
            "before":{"verdict":"pass"}, "after":check,
        }]});
        let context = advice_context(&report, Some(&comparison));
        assert_eq!(context[0]["reason"], "unknown_reason");
        assert_eq!(context[0]["change_status"], "new");
        assert_eq!(context[0]["trend"], "regression");
        assert!(!context.to_string().contains("private"));

        let incompatible = json!({"changes":[{"id":check["id"], "status":"not_comparable"}]});
        let context = advice_context(&report, Some(&incompatible));
        assert!(context[0]["change_status"].is_null());
        assert!(context[0]["trend"].is_null());
    }
}

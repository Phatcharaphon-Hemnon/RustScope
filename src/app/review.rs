use crate::llm;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::collections::BTreeSet;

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

pub(super) async fn advise(result: &mut Value, model: &str) {
    let checks: Vec<_> = result["checks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|check| check["verdict"] != "pass")
        .collect();
    let mut advice = Vec::new();
    for batch in checks.chunks(16) {
        // Keep resource IDs, artifact paths, source and observations local.
        let summaries = batch
            .iter()
            .enumerate()
            .map(|(index, check)| {
                json!({"index":index,"rule":check["rule_id"],"verdict":check["verdict"],
                "category":check["category"],"reason":check["reason"],"remediation":check["fix"]})
            })
            .collect();
        match llm::local_review(model, &Value::Array(summaries))
            .await
            .and_then(|reply| validate(reply, batch))
        {
            Ok(items) => advice.extend(items),
            Err(_) => {
                eprintln!(
                    "Local review unavailable or invalid. Check the Ollama model and loopback URL."
                );
                result["review"] = json!({"status":"unavailable","advice":[]});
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
}

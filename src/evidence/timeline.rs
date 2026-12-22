use super::{FAIL, PASS, compare_change, result_checks, source_for};
use anyhow::Result;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

#[derive(Default)]
pub(crate) struct Timeline {
    observations: BTreeMap<String, BTreeMap<String, Observation>>,
}

struct Observation {
    run_id: Value,
    report: Arc<Value>,
    check: Value,
}

impl Timeline {
    pub(crate) fn apply(&mut self, id: &Value, report: &Value) -> Result<Value> {
        if report["error"].is_string() {
            return Ok(
                json!({"id":id,"error":report["error"],"changes":[],"pending":self.pending()}),
            );
        }
        let current = result_checks(report)?;
        let metadata = Arc::new(json!({
            "project":report["project"],"environment":report["environment"],
            "build_id":report["build_id"],"revision":report["revision"],
            "ruleset_version":report["ruleset_version"],
            "source":{
                "kind":report["source"]["kind"], "endpoint":report["source"]["endpoint"],
                "context":{
                    "status":report["source"]["context"]["status"],
                    "kind":report["source"]["context"]["kind"],
                    "media_kind":report["source"]["context"]["media_kind"],
                },
            },
        }));
        let ids: BTreeSet<_> = self
            .observations
            .keys()
            .cloned()
            .chain(current.keys().map(|id| (*id).to_owned()))
            .collect();
        let mut changes = Vec::new();
        for check_id in ids {
            let candidate = current.get(check_id.as_str()).copied();
            let observations = self.observations.entry(check_id.clone()).or_default();
            let key = candidate.map(|check| observation_scope(report, check));
            let matching = key.as_ref().and_then(|key| observations.get(key));
            let prior = matching.or_else(|| {
                observations
                    .values()
                    .filter(|old| candidate.is_some() || old.check["verdict"] == FAIL)
                    .max_by_key(|old| old.run_id.as_str())
            });
            if candidate.is_none() && prior.is_none() {
                continue;
            }
            let change = compare_change(
                &check_id,
                prior.map(|old| old.report.as_ref()).unwrap_or(report),
                report,
                prior.map(|old| &old.check),
                candidate,
            );
            if let (Some(check), Some(key)) = (candidate, key)
                && matches!(check["verdict"].as_str(), Some(PASS | FAIL))
            {
                let advances = matching.is_none_or(|old| {
                    super::fresh_record(
                        &old.check,
                        check,
                        old.report["build_id"] != report["build_id"],
                        old.report["revision"] == report["revision"],
                    )
                });
                // A missing or stale observation leaves the last comparable verdict in place.
                if advances && (matching.is_none() || change["status"] != "not_comparable") {
                    observations.insert(
                        key,
                        Observation {
                            run_id: id.clone(),
                            report: Arc::clone(&metadata),
                            check: check.clone(),
                        },
                    );
                }
            }
            changes.push(change);
        }
        Ok(json!({
            "id":id,"build_id":report["build_id"],"revision":report["revision"],
            "source":report["source"]["kind"],"kind":super::report_kind(report),"captured_at":report["source"]["captured_at"],
            "context":report["source"]["context"],"changes":changes,"pending":self.pending(),
        }))
    }

    fn pending(&self) -> Vec<Value> {
        self.observations
            .values()
            .flat_map(|observations| observations.values())
            .filter(|old| old.check["verdict"] == FAIL)
            .map(|old| {
                json!({
                    "id":old.check["id"],"run_id":old.run_id,"build_id":old.report["build_id"],
                    "reason":old.check["reason"],"source":source_for(&old.report, &old.check),
                })
            })
            .collect()
    }
}

fn observation_scope(report: &Value, check: &Value) -> String {
    let source = source_for(report, check);
    let is_url = source == "url";
    let context = &report["source"]["context"];
    let response_control = is_url && check["rule_id"] != "A04-URL";
    json!([
        report["project"],
        report["environment"],
        source,
        is_url.then_some(&report["source"]["endpoint"]),
        response_control.then_some(&context["status"]),
        response_control.then_some(&context["kind"]),
        response_control.then_some(&context["media_kind"]),
        report["ruleset_version"],
        check["rule_version"],
        check["expected"]
    ])
    .to_string()
}

pub(crate) fn summarize(runs: &[Value]) -> Result<Value> {
    let mut state = Timeline::default();
    let entries = runs
        .iter()
        .enumerate()
        .map(|(index, report)| state.apply(&json!(format!("{index:020}")), report))
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({"runs":entries,"next_offset":null}))
}

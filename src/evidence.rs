use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const PASS: &str = "pass";
const FAIL: &str = "fail";
const UNKNOWN: &str = "insufficient_evidence";
const RULES: [&str; 6] = ["A01-01", "A02-02", "A04-04", "A05-01", "A07-07", "A09-01"];

struct Rule {
    severity: &'static str,
    artifact: &'static str,
    fix: &'static str,
    verify: &'static str,
}

fn rule(id: &str) -> Rule {
    let (severity, artifact, fix, verify) = match id {
        "A01-01" => (
            "high",
            "authorization-ci",
            "Align the route authorization with the role policy.",
            "Export the route configuration and repeat the named role assertion.",
        ),
        "A02-02" => (
            "medium",
            "https-headers",
            "Set HSTS max-age on the HTTPS response boundary.",
            "Capture fresh HTTPS headers for the designated host.",
        ),
        "A04-04" => (
            "high",
            "transport-ci",
            "Align TLS configuration and certificate validation with transport policy.",
            "Export the TLS settings and repeat certificate validation.",
        ),
        "A05-01" => (
            "high",
            "query-ci",
            "Bind query inputs using the data-access library's parameter API.",
            "Export the updated query call-site metadata and CI assertion.",
        ),
        "A07-07" => (
            "medium",
            "session-cookie",
            "Align session cookie attributes and expiry with session policy.",
            "Capture fresh redacted session-cookie attributes and middleware settings.",
        ),
        "A09-01" => (
            "medium",
            "signin-audit",
            "Review the sign-in event emitter and audit delivery.",
            "Repeat the CI sign-in and export the complete audit window.",
        ),
        _ => unreachable!("validated rule ID"),
    };
    Rule {
        severity,
        artifact,
        fix,
        verify,
    }
}

fn array<'a>(value: &'a Value, key: &str) -> Result<&'a [Value]> {
    value[key]
        .as_array()
        .map(Vec::as_slice)
        .with_context(|| format!("Expected array {key}"))
}

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .with_context(|| format!("Expected nonempty string {key}"))
}

fn categories() -> BTreeMap<String, Value> {
    RULES
        .iter()
        .map(|id| (format!("{}:2025", &id[..3]), counts()))
        .collect()
}

fn counts() -> Value {
    json!({PASS:0, FAIL:0, UNKNOWN:0})
}

fn increment(counts: &mut Value, verdict: &str) {
    counts[verdict] = json!(counts[verdict].as_u64().unwrap_or_default() + 1);
}

fn policy_valid(rule: &str, expected: &Value) -> bool {
    match rule {
        "A01-01" => {
            field(expected, "route").is_ok()
                && field(expected, "role").is_ok()
                && expected["allowed"].is_boolean()
        }
        "A02-02" => expected["min_max_age_seconds"]
            .as_u64()
            .is_some_and(|n| n > 0),
        "A04-04" => matches!(expected["min_tls"].as_str(), Some("1.2" | "1.3")),
        "A05-01" => expected["parameterized"] == true,
        "A07-07" => {
            expected["secure"].is_boolean()
                && expected["http_only"].is_boolean()
                && matches!(
                    expected["same_site"].as_str(),
                    Some("Strict" | "Lax" | "None")
                )
                && expected["max_age_seconds"].as_u64().is_some()
        }
        "A09-01" => matches!(expected["outcome"].as_str(), Some("success" | "failure")),
        _ => false,
    }
}

fn hsts(data: &Value, expected: &Value) -> Option<(bool, Value)> {
    if data["scheme"] != "https" {
        return None;
    }
    let headers = data["headers"].as_object()?;
    let mut values = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("strict-transport-security"));
    let Some((_, value)) = values.next() else {
        return Some((false, json!({"header_present":false})));
    };
    let value = match value.as_array() {
        Some(items) if items.len() == 1 => &items[0],
        Some(_) => return Some((false, json!({"malformed_header":true}))),
        None => value,
    };
    let raw = value.as_str()?;
    let mut ages = raw.split(';').filter_map(|part| {
        let (key, value) = part.split_once('=').unwrap_or((part, ""));
        key.trim()
            .eq_ignore_ascii_case("max-age")
            .then(|| value.trim())
    });
    let age = ages.next().and_then(|age| {
        let age = age
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .unwrap_or(age);
        age.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| age.parse::<u64>().ok())
            .flatten()
    });
    match age {
        Some(age) if ages.next().is_none() && values.next().is_none() && !raw.contains(',') => {
            Some((
                age >= expected["min_max_age_seconds"].as_u64()?,
                json!({"max_age_seconds":age}),
            ))
        }
        _ => Some((false, json!({"malformed_header":true}))),
    }
}

fn sign_in(data: &Value, expected: &Value) -> Option<(bool, Value)> {
    let test = &data["test"];
    let audit = &data["audit"];
    let id = field(test, "correlation_id").ok()?;
    let time = test["timestamp"].as_i64()?;
    let start = audit["window_start"].as_i64()?;
    let end = audit["window_end"].as_i64()?;
    if test["completed"] != true || audit["complete"] != true || !(start..=end).contains(&time) {
        return None;
    }
    let events = audit["events"].as_array()?;
    if events
        .iter()
        .any(|event| field(event, "correlation_id").is_err() || field(event, "type").is_err())
    {
        return None;
    }
    let mut matches = events
        .iter()
        .filter(|event| event["correlation_id"] == id && event["type"] == "sign_in");
    let Some(event) = matches.next() else {
        return Some((false, json!({"matching_event":false})));
    };
    if matches.next().is_some() {
        return None;
    }
    let in_window = event["timestamp"]
        .as_i64()
        .is_some_and(|t| (start..=end).contains(&t));
    let matching_outcome = event["outcome"] == expected["outcome"];
    Some((
        in_window && matching_outcome,
        json!({"matching_event":true,"timestamp_in_window":in_window,"outcome_matches":matching_outcome}),
    ))
}

fn evaluate(rule: &str, data: &Value, expected: &Value) -> Option<(bool, Value)> {
    match rule {
        "A01-01" => {
            if data["route"] != expected["route"] || data["role"] != expected["role"] {
                return None;
            }
            let configured = data["configured_allowed"].as_bool()?;
            let asserted = data["ci_observed_allowed"].as_bool()?;
            let allowed = expected["allowed"].as_bool()?;
            Some((
                configured == allowed && asserted == allowed,
                json!({"configured_allowed":configured,"ci_observed_allowed":asserted}),
            ))
        }
        "A02-02" => hsts(data, expected),
        "A04-04" => {
            if data["timed_out"] == true {
                return None;
            }
            let tls = data["min_tls"].as_str()?;
            if !matches!(tls, "1.0" | "1.1" | "1.2" | "1.3") {
                return None;
            }
            let valid = data["certificate_valid"].as_bool()?;
            Some((
                valid && tls >= expected["min_tls"].as_str()?,
                json!({"min_tls":tls,"certificate_valid":valid}),
            ))
        }
        "A05-01" => {
            let framework = data["framework"].as_str()?;
            if framework != "sqlx" || field(data, "call_site").is_err() {
                return None;
            }
            let parameterized = data["parameterized"].as_bool()?;
            let assertion = data["ci_assertion_passed"].as_bool()?;
            Some((
                parameterized && assertion,
                json!({"framework":framework,"parameterized":parameterized,"ci_assertion_passed":assertion}),
            ))
        }
        "A07-07" => {
            let secure = data["secure"].as_bool()?;
            let http_only = data["http_only"].as_bool()?;
            let same_site = data["same_site"].as_str()?;
            if !matches!(same_site, "Strict" | "Lax" | "None" | "Missing") {
                return None;
            }
            let age = data["max_age_seconds"].as_u64()?;
            let configured_age = data["configured_max_age_seconds"].as_u64()?;
            let limit = expected["max_age_seconds"].as_u64()?;
            let pass = secure == expected["secure"].as_bool()?
                && http_only == expected["http_only"].as_bool()?
                && same_site == expected["same_site"].as_str()?
                && age <= limit
                && configured_age <= limit;
            Some((
                pass,
                json!({"secure":secure,"http_only":http_only,"same_site":same_site,"max_age_seconds":age,"configured_max_age_seconds":configured_age}),
            ))
        }
        "A09-01" => sign_in(data, expected),
        _ => None,
    }
}

fn latest_observation<'a>(current: &[&'a Value]) -> Option<&'a Value> {
    if let [observation] = current {
        return Some(observation);
    }
    let mut times = BTreeMap::new();
    for &observation in current {
        let time = observation["captured_at"].as_i64()?;
        times
            .entry(time)
            .and_modify(|value| *value = None)
            .or_insert(Some(observation));
    }
    times.pop_last()?.1
}

pub fn check(bundle: &Value, hardcore: bool) -> Result<Value> {
    ensure!(bundle["schema_version"] == 1, "Unsupported bundle schema");
    for key in ["project", "environment", "revision", "build_id"] {
        field(bundle, key)?;
    }
    let observations = array(bundle, "observations")?;
    let mut by_control = BTreeMap::<_, Vec<_>>::new();
    let mut seen_refs = BTreeSet::new();
    for obs in observations {
        let key = (field(obs, "rule_id")?, field(obs, "resource")?);
        let reference = field(obs, "ref")?;
        ensure!(
            seen_refs.insert(reference),
            "Duplicate observation reference {reference}"
        );
        field(obs, "revision")?;
        field(obs, "build_id")?;
        by_control.entry(key).or_default().push(obs);
    }
    let mut total = counts();
    let mut category_counts = categories();
    let mut rule_counts: BTreeMap<_, _> = RULES.iter().map(|id| (*id, counts())).collect();
    let mut checks = BTreeMap::new();
    let mut consistency = Vec::new();
    for control in array(bundle, "controls")? {
        let rule_id = field(control, "rule_id")?;
        let resource = field(control, "resource")?;
        let id = format!("{rule_id}/{resource}");
        ensure!(!checks.contains_key(&id), "Duplicate control {id}");
        ensure!(RULES.contains(&rule_id), "Unsupported rule {rule_id}");
        let expected = &control["expected"];
        ensure!(policy_valid(rule_id, expected), "Invalid policy for {id}");
        let policy_keys: &[&str] = match rule_id {
            "A01-01" => &["route", "role", "allowed"],
            "A02-02" => &["min_max_age_seconds"],
            "A04-04" => &["min_tls"],
            "A05-01" => &["parameterized"],
            "A07-07" => &["secure", "http_only", "same_site", "max_age_seconds"],
            _ => &["outcome"],
        };
        ensure!(
            expected
                .as_object()
                .is_some_and(|fields| fields.len() == policy_keys.len()),
            "Unsupported policy field for {id}"
        );
        let rule = rule(rule_id);
        let category = format!("{}:2025", &rule_id[..3]);
        let all = by_control
            .get(&(rule_id, resource))
            .map_or(&[][..], Vec::as_slice);
        let is_current = |obs: &Value| {
            obs["build_id"] == bundle["build_id"] && obs["revision"] == bundle["revision"]
        };
        let current: Vec<_> = all.iter().copied().filter(|obs| is_current(obs)).collect();
        let observation = latest_observation(&current);
        let evidence = observation
            .filter(|obs| obs["complete"] == true)
            .and_then(|obs| evaluate(rule_id, &obs["data"], expected));
        let (verdict, observed, reason) = match evidence {
            Some((true, data)) => (PASS, data, "policy_satisfied"),
            Some((false, data)) => (FAIL, data, "policy_violation"),
            None if all.is_empty() => (UNKNOWN, Value::Null, "missing_capture"),
            None if current.is_empty() => (UNKNOWN, Value::Null, "stale_capture"),
            None if observation.is_none() => (UNKNOWN, Value::Null, "ambiguous_capture"),
            None => (UNKNOWN, Value::Null, "incomplete_or_unsupported_capture"),
        };
        let mapping = &control["setting"];
        let mapped = mapping["revision"] == bundle["revision"]
            && field(mapping, "id").is_ok()
            && field(mapping, "ref").is_ok()
            && mapping["ambiguous"] != true;
        let mut refs = BTreeSet::new();
        if let Some(obs) = observation {
            refs.insert(field(obs, "ref")?);
        } else {
            refs.extend(all.iter().filter_map(|obs| obs["ref"].as_str()));
        }
        if mapped {
            refs.insert(field(mapping, "ref")?);
        }
        if hardcore {
            for obs in all.iter().filter(|obs| !is_current(obs)) {
                consistency
                    .push(json!({"id":id,"reason":"stale_capture","evidence_ref":obs["ref"]}));
            }
            if verdict == UNKNOWN && reason != "stale_capture" {
                consistency.push(json!({"id":id,"reason":reason}));
            }
            if rule_id == "A02-02"
                && mapped
                && mapping["configured_max_age_seconds"]
                    .as_u64()
                    .zip(observed["max_age_seconds"].as_u64())
                    .is_some_and(|(configured, captured)| configured != captured)
            {
                consistency.push(json!({"id":id,"reason":"configuration_mismatch","configured_max_age_seconds":mapping["configured_max_age_seconds"],"captured_max_age_seconds":observed["max_age_seconds"]}));
            }
        }
        increment(&mut total, verdict);
        increment(
            category_counts
                .get_mut(&category)
                .expect("supported category"),
            verdict,
        );
        increment(
            rule_counts.get_mut(rule_id).expect("supported rule"),
            verdict,
        );
        let fix = if rule_id == "A02-02" {
            format!(
                "Set HSTS max-age on the HTTPS response boundary to at least {} seconds.",
                expected["min_max_age_seconds"]
            )
        } else {
            rule.fix.to_owned()
        };
        let location = if mapped {
            mapping["location"].as_str()
        } else {
            observation.and_then(|obs| {
                obs["location"].as_str().or_else(|| {
                    if rule_id == "A05-01" && obs["data"]["framework"] == "sqlx" {
                        obs["data"]["call_site"].as_str()
                    } else {
                        None
                    }
                })
            })
        };
        checks.insert(id.clone(), json!({
            "id":id,"rule_id":rule_id,"rule_version":"1","category":category,"resource":resource,
            "verdict":verdict,"severity":control["severity"].as_str().unwrap_or(rule.severity),
            "expected":expected,"observed":observed,"evidence_refs":refs,"reason":reason,
            "observation_ref":observation.and_then(|obs| obs["ref"].as_str()),
            "captured_at":observation.and_then(|obs| obs["captured_at"].as_i64()),
            "setting_id":mapped.then(|| mapping["id"].as_str()).flatten(),
            "location":location,
            "setting_revision":mapped.then_some(&bundle["revision"]),
            "artifact":control["artifact"].as_str().unwrap_or(rule.artifact),"job":control["job"].as_str(),
            "fix":fix,"verify":rule.verify
        }));
    }
    consistency.sort_by_key(Value::to_string);
    Ok(json!({
        "schema_version":1,"ruleset_version":"1","project":bundle["project"],"environment":bundle["environment"],
        "revision":bundle["revision"],"build_id":bundle["build_id"],"mode":if hardcore {"hardcore"} else {"standard"},
        "coverage":{"total":total,"rules":rule_counts,"categories":category_counts},
        "checks":checks.into_values().collect::<Vec<_>>(),"consistency":consistency,
    }))
}

/// URL observations and app-side assertions retain their original evidence references.
pub(crate) fn combine(mut capture: Value, local: Option<Value>, hardcore: bool) -> Result<Value> {
    capture["mode"] = json!(if hardcore { "hardcore" } else { "standard" });
    let Some(app) = local else { return Ok(capture) };
    if let Some(build) = capture["source"]["demo_build"].as_str() {
        ensure!(
            app["build_id"] == build,
            "Demo response and application evidence describe different builds"
        );
    }
    let app_checks = array(&app, "checks")?;
    let mut checks = Vec::new();
    for check in array(&capture, "checks")? {
        let id = &check["rule_id"];
        if matches!(id.as_str(), Some("A01-01" | "A05-01" | "A09-01"))
            && app_checks.iter().any(|item| item["rule_id"] == *id)
        {
            continue;
        }
        checks.push(check.clone());
    }
    checks.extend_from_slice(app_checks);
    checks.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    let mut total = counts();
    let mut categories = categories();
    let mut rules = BTreeMap::new();
    for check in &checks {
        let verdict = field(check, "verdict")?;
        increment(&mut total, verdict);
        increment(
            categories
                .entry(field(check, "category")?.to_owned())
                .or_insert_with(counts),
            verdict,
        );
        increment(
            rules.entry(field(check, "rule_id")?).or_insert_with(counts),
            verdict,
        );
    }
    capture["coverage"] = json!({"total":total,"categories":categories,"rules":rules});
    capture["source"]["origin"] = capture["project"].clone();
    for key in ["project", "environment", "revision", "build_id"] {
        capture[key] = app[key].clone();
    }
    capture["consistency"] = app["consistency"].clone();
    capture["checks"] = Value::Array(checks);
    result_checks(&capture)?;
    Ok(capture)
}

fn result_checks(result: &Value) -> Result<BTreeMap<&str, &Value>> {
    ensure!(result["schema_version"] == 1, "Unsupported result schema");
    for key in [
        "ruleset_version",
        "project",
        "environment",
        "revision",
        "build_id",
    ] {
        field(result, key)?;
    }
    let mut checks = BTreeMap::new();
    for check in array(result, "checks")? {
        let id = field(check, "id")?;
        let rule_id = field(check, "rule_id")?;
        let resource = field(check, "resource")?;
        ensure!(
            id == format!("{rule_id}/{resource}"),
            "Invalid check identity {id}"
        );
        ensure!(
            matches!(field(check, "verdict")?, PASS | FAIL | UNKNOWN),
            "Invalid verdict for {id}"
        );
        field(check, "rule_version")?;
        ensure!(
            check["expected"].is_object(),
            "Missing effective policy for {id}"
        );
        ensure!(
            array(check, "evidence_refs")?.iter().all(Value::is_string),
            "Invalid evidence references for {id}"
        );
        ensure!(
            checks.insert(id, check).is_none(),
            "Duplicate result check {id}"
        );
    }
    Ok(checks)
}

fn severity_rank(severity: &str) -> u8 {
    match severity.to_ascii_lowercase().as_str() {
        "info" | "informational" => 0,
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        "critical" => 4,
        _ => 5,
    }
}

pub fn next(result: &Value) -> Result<Value> {
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for (id, check) in result_checks(result)? {
        let setting = &check["setting_id"];
        let key = match check["verdict"].as_str() {
            Some(UNKNOWN) => json!(["collect_evidence", field(check, "artifact")?, check["job"]]),
            Some(FAIL) if setting.as_str().is_some_and(|id| !id.trim().is_empty()) => json!([
                "edit_setting",
                setting,
                check["rule_id"],
                check["rule_version"],
                check["expected"],
                check["fix"],
                check["location"]
            ]),
            Some(FAIL) => json!(["inspect_source", id]),
            _ => continue,
        };
        groups
            .entry(key.to_string())
            .or_default()
            .push((key, check));
    }

    let mut actions = Vec::new();
    for members in groups.into_values() {
        let (key, check) = &members[0];
        let action = key[0].as_str().expect("action key contains action type");
        let severity = members
            .iter()
            .filter_map(|(_, item)| item["severity"].as_str())
            .max_by_key(|severity| severity_rank(severity))
            .unwrap_or("unknown");
        let evidence_refs: BTreeSet<_> = members
            .iter()
            .flat_map(|(_, item)| item["evidence_refs"].as_array().into_iter().flatten())
            .filter_map(Value::as_str)
            .collect();
        let check_ids: Vec<_> = members.iter().map(|(_, item)| &item["id"]).collect();
        let resources: BTreeSet<_> = members
            .iter()
            .filter_map(|(_, item)| item["resource"].as_str())
            .collect();
        let requires: BTreeSet<_> = members
            .iter()
            .filter_map(|(_, item)| item["verify"].as_str())
            .collect();
        let jobs: BTreeSet<_> = members
            .iter()
            .filter_map(|(_, item)| item["job"].as_str())
            .collect();
        let change = match action {
            "collect_evidence" => format!(
                "Collect a complete current-build {} artifact.",
                field(check, "artifact")?
            ),
            "inspect_source" => format!(
                "{} Provide the effective deployment mapping when available.",
                field(check, "fix")?
            ),
            _ => field(check, "fix")?.to_owned(),
        };
        actions.push(json!({
            "action":action, "check_ids":check_ids, "severity":severity, "evidence_refs":evidence_refs,
            "setting_id": if action == "edit_setting" { &check["setting_id"] } else { &Value::Null },
            "location": if action == "collect_evidence" { &Value::Null } else { &check["location"] },
            "artifact":check["artifact"], "change":change,
            "verify":{
                "job": (jobs.len() == 1).then(|| jobs.first().copied()).flatten(),
                "jobs":jobs,
                "resource": (resources.len() == 1).then(|| resources.first().copied()).flatten(),
                "resources":resources,
                "requires":requires.into_iter().collect::<Vec<_>>().join(" "),
            },
        }));
    }
    actions.sort_by(|left, right| {
        let rank = |action: &Value| severity_rank(action["severity"].as_str().unwrap_or("unknown"));
        let size = |action: &Value| action["check_ids"].as_array().map_or(0, Vec::len);
        rank(right)
            .cmp(&rank(left))
            .then_with(|| size(right).cmp(&size(left)))
            .then_with(|| {
                left["check_ids"][0]
                    .as_str()
                    .cmp(&right["check_ids"][0].as_str())
            })
    });
    Ok(json!(actions))
}

const CHANGE_STATUSES: [&str; 5] = [
    "new",
    "persistent",
    "verified_fixed",
    "not_comparable",
    "unchanged",
];

fn fresh_record(
    previous: &Value,
    candidate: &Value,
    different_build: bool,
    same_revision: bool,
) -> bool {
    let Some(reference) = candidate["observation_ref"]
        .as_str()
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    if previous["observation_ref"] == reference
        || !candidate["evidence_refs"]
            .as_array()
            .is_some_and(|refs| refs.iter().any(|r| r == reference))
    {
        return false;
    }
    match (
        previous["captured_at"].as_i64(),
        candidate["captured_at"].as_i64(),
    ) {
        (Some(old), Some(new)) => (different_build || same_revision) && new > old,
        (Some(_), None) => false,
        _ => different_build,
    }
}

pub(crate) fn classify(
    before: Option<&Value>,
    after: Option<&Value>,
    different_build: bool,
    same_revision: bool,
) -> (&'static str, &'static str) {
    let Some(previous) = before.filter(|check| check["verdict"] == FAIL) else {
        return match after.map(|check| &check["verdict"]) {
            Some(verdict) if verdict == FAIL => ("new", "no_baseline_failure"),
            Some(verdict) if verdict == PASS => ("unchanged", "no_failure"),
            Some(_) => ("not_comparable", "candidate_insufficient_evidence"),
            None => ("not_comparable", "candidate_control_missing"),
        };
    };
    let Some(candidate) = after else {
        return ("not_comparable", "candidate_control_missing");
    };
    if candidate["rule_version"] != previous["rule_version"] {
        return ("not_comparable", "rule_version_changed");
    }
    if candidate["expected"] != previous["expected"] {
        return ("not_comparable", "effective_policy_changed");
    }
    match candidate["verdict"].as_str() {
        Some(FAIL) => ("persistent", "failure_persists"),
        Some(PASS) if fresh_record(previous, candidate, different_build, same_revision) => {
            ("verified_fixed", "fresh_evidence_satisfies_policy")
        }
        Some(PASS) => ("not_comparable", "fresh_evidence_required"),
        _ => ("not_comparable", "candidate_insufficient_evidence"),
    }
}

pub fn diff(before: &Value, after: &Value) -> Result<Value> {
    let prior = result_checks(before)?;
    let current = result_checks(after)?;
    ensure!(
        before["project"] == after["project"],
        "Results belong to different projects"
    );
    ensure!(
        before["environment"] == after["environment"],
        "Results belong to different environments"
    );
    let ids: BTreeSet<_> = prior.keys().chain(current.keys()).copied().collect();
    let mut counts: BTreeMap<_, usize> = CHANGE_STATUSES
        .into_iter()
        .map(|status| (status, 0))
        .collect();
    let mut changes = Vec::with_capacity(ids.len());
    for id in ids {
        let previous = prior.get(id).copied();
        let candidate = current.get(id).copied();
        let (status, reason) = classify(
            previous,
            candidate,
            before["build_id"] != after["build_id"],
            before["revision"] == after["revision"],
        );
        *counts.get_mut(status).expect("known comparison status") += 1;
        changes.push(
            json!({"id":id,"status":status,"before":previous,"after":candidate,"reason":reason}),
        );
    }
    Ok(json!({
        "schema_version":1, "project":after["project"], "environment":after["environment"],
        "before_build_id":before["build_id"], "after_build_id":after["build_id"], "counts":counts,
        "changes":changes,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(number: u8) -> Value {
        let source = match number {
            41 => include_str!("../examples/release-41.json"),
            42 => include_str!("../examples/release-42.json"),
            _ => panic!("unsupported test release"),
        };
        serde_json::from_str(source).unwrap()
    }

    fn by_id<'a>(result: &'a Value, id: &str) -> &'a Value {
        result["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["id"] == id)
            .unwrap()
    }

    #[test]
    fn reused_or_older_capture_cannot_close_a_failure() {
        let before = check(&release(41), false).unwrap();
        let mut after = check(&release(42), false).unwrap();
        let original = diff(&before, &after).unwrap();
        let change = original["changes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["status"] == "verified_fixed")
            .unwrap();
        let item = after["checks"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|item| item["id"] == change["id"])
            .unwrap();
        item["observation_ref"] = change["before"]["observation_ref"].clone();
        item["evidence_refs"] = change["before"]["evidence_refs"].clone();
        assert_eq!(
            diff(&before, &after).unwrap()["counts"]["verified_fixed"],
            9
        );
        let mut old = change["before"].clone();
        let mut new = change["after"].clone();
        old["captured_at"] = json!(100);
        for time in [Value::Null, json!(99), json!(100)] {
            new["captured_at"] = time;
            assert!(!fresh_record(&old, &new, true, false));
        }
    }

    #[test]
    fn checkout_examples_show_two_edits_then_one_edit_and_one_capture() {
        let before = check(&release(41), false).unwrap();
        let after = check(&release(42), false).unwrap();
        assert_eq!(
            before["coverage"]["total"],
            json!({PASS:5, FAIL:12, UNKNOWN:0})
        );
        assert_eq!(
            after["coverage"]["total"],
            json!({PASS:15, FAIL:1, UNKNOWN:1})
        );
        let queue = next(&before).unwrap();
        assert_eq!(queue.as_array().unwrap().len(), 2);
        assert_eq!(queue[0]["setting_id"], "proxy.hsts");
        assert_eq!(queue[0]["location"], "deploy/proxy.conf:38");
        assert_eq!(queue[0]["check_ids"].as_array().unwrap().len(), 11);
        assert_eq!(queue[1]["setting_id"], "accounts.hsts");
        let queue = next(&after).unwrap();
        assert_eq!(queue.as_array().unwrap().len(), 2);
        assert_eq!(queue[0]["action"], "edit_setting");
        assert_eq!(queue[1]["action"], "collect_evidence");
        assert_eq!(queue[1]["check_ids"], json!(["A02-02/receipts-https"]));
        assert_eq!(queue[1]["verify"]["job"], "capture-https-headers");
        assert_eq!(
            diff(&before, &after).unwrap()["counts"],
            json!({
                "new":0,"persistent":1,"verified_fixed":10,"not_comparable":1,"unchanged":5
            })
        );
    }

    #[test]
    fn new_rule_fixtures_demonstrate_failures_and_incomplete_evidence() {
        for (rule_id, resource, field_name, replacement) in [
            (
                "A01-01",
                "orders-viewer",
                "ci_observed_allowed",
                json!(false),
            ),
            ("A04-04", "checkout-transport", "min_tls", json!("1.0")),
            ("A05-01", "order-lookup", "parameterized", json!(false)),
            ("A07-07", "checkout-session", "secure", json!(false)),
            (
                "A09-01",
                "checkout-sign-in",
                "audit",
                json!({
                    "window_start":1800041990, "window_end":1800042010, "complete":true, "events":[]
                }),
            ),
        ] {
            let mut bundle = release(42);
            let id = format!("{rule_id}/{resource}");
            let index = bundle["observations"]
                .as_array()
                .unwrap()
                .iter()
                .position(|item| item["resource"] == resource)
                .unwrap();
            assert_eq!(by_id(&check(&bundle, false).unwrap(), &id)["verdict"], PASS);
            bundle["observations"][index]["data"][field_name] = replacement;
            let result = check(&bundle, false).unwrap();
            let failed = by_id(&result, &id);
            assert_eq!(failed["verdict"], FAIL, "{id}");
            assert!(failed["location"].is_string());
            assert!(
                next(&result)
                    .unwrap()
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|action| {
                        action["action"] == "inspect_source" && action["check_ids"] == json!([id])
                    })
            );
            bundle["observations"][index]["complete"] = json!(false);
            assert_eq!(
                by_id(&check(&bundle, false).unwrap(), &id)["verdict"],
                UNKNOWN
            );
        }
    }

    #[test]
    fn policy_changes_and_stale_observations_do_not_close_failures() {
        let before = check(&release(41), false).unwrap();
        let mut candidate = release(42);
        candidate["controls"][0]["expected"]["min_max_age_seconds"] = json!(60);
        candidate["observations"][1]["revision"] = json!("checkout-41");
        let result = check(&candidate, true).unwrap();
        assert_eq!(by_id(&result, "A02-02/accounts-https")["verdict"], PASS);
        assert_eq!(
            by_id(&result, "A02-02/api-https")["reason"],
            "stale_capture"
        );
        let comparison = diff(&before, &result).unwrap();
        assert_eq!(
            comparison["changes"][1]["reason"],
            "effective_policy_changed"
        );
        assert_eq!(comparison["counts"]["not_comparable"], 3);
    }

    #[test]
    fn current_response_decides_hsts_even_when_the_setting_disagrees() {
        let mut candidate = release(42);
        candidate["controls"][0]["setting"]["configured_max_age_seconds"] = json!(31536000);
        let result = check(&candidate, true).unwrap();
        assert_eq!(by_id(&result, "A02-02/accounts-https")["verdict"], FAIL);
        assert!(
            result["consistency"]
                .as_array()
                .unwrap()
                .iter()
                .any(|note| {
                    note["id"] == "A02-02/accounts-https"
                        && note["reason"] == "configuration_mismatch"
                })
        );
    }

    #[test]
    fn fresh_same_build_capture_can_verify_a_fix_and_tied_captures_are_unknown() {
        let mut bundle = release(41);
        bundle["observations"][0]["captured_at"] = json!(1);
        let before = check(&bundle, false).unwrap();
        let mut rerun = bundle["observations"][0].clone();
        rerun["captured_at"] = json!(2);
        rerun["ref"] = json!("responses/accounts-41-rerun");
        rerun["data"]["headers"]["strict-transport-security"] = json!("max-age=31536000");
        bundle["observations"]
            .as_array_mut()
            .unwrap()
            .push(rerun.clone());
        let after = check(&bundle, false).unwrap();
        assert_eq!(
            diff(&before, &after).unwrap()["counts"]["verified_fixed"],
            1
        );
        rerun["ref"] = json!("responses/accounts-41-another-rerun");
        bundle["observations"].as_array_mut().unwrap().push(rerun);
        assert_eq!(
            by_id(&check(&bundle, false).unwrap(), "A02-02/accounts-https")["reason"],
            "ambiguous_capture"
        );
    }

    #[test]
    fn duplicate_controls_and_unrelated_results_are_rejected() {
        let mut bundle = release(42);
        let control = bundle["controls"][0].clone();
        bundle["controls"].as_array_mut().unwrap().push(control);
        assert!(check(&bundle, false).is_err());
        let before = check(&release(41), false).unwrap();
        let mut after = check(&release(42), false).unwrap();
        after["environment"] = json!("staging");
        assert!(diff(&before, &after).is_err());
    }
}

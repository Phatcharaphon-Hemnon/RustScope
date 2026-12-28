//! Shared application operations for the terminal and loopback workbench.
use super::{export, report_history as history, review, url_check};
use crate::{auth, evidence};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};

pub(super) fn print_help() {
    println!("Local workbench (no project login)
  rustscope capabilities --format json
  rustscope check [HTTPS_URL] [--bundle FILE] [--save] [--use-policy] [--format json --include-run-id]
  rustscope history [--search TEXT] [--offset N] [--format json]
  rustscope report [RUN] [--format json]
  rustscope timeline [RUN] [--offset N] [--format text|json]
  rustscope coverage [RUN] [--format text|json]
  rustscope save RESULT
  rustscope findings [RUN] [FILTERS] [--format json]
  rustscope review CHECK_ID... --decision DECISION --author NAME --rationale NOTE [--review-date DATE] [--run RUN]
  rustscope export [RUN] [FILTERS] --format json|csv|html|markdown|junit [--output FILE]
  rustscope policy [--mode standard|hardcore] [--fail-on fail|incomplete] [--min-severity LEVEL]
                   [--local-model MODEL] [--export-format FORMAT] [--reset]
  rustscope advise [RUN] --local-model MODEL
  RUN defaults to latest. Use previous or an ID from history. diff and next also accept saved runs.
  FILTERS: --search TEXT --verdict VALUE --change VALUE --decision VALUE --severity LEVEL --rule ID --status VALUE --baseline RUN
  DECISION: confirmed | false_positive | accepted_risk | awaiting_verification");
}

fn severity(value: &str) -> Option<u8> {
    match value {
        "informational" | "info" => Some(0),
        "low" => Some(1),
        "medium" => Some(2),
        "high" => Some(3),
        "critical" => Some(4),
        _ => None,
    }
}

fn gate(result: &Value, fail_on: Option<&str>, minimum: Option<&str>) -> Result<Value> {
    let fail_on = fail_on.or_else(|| minimum.map(|_| "fail"));
    ensure!(
        matches!(fail_on, None | Some("fail" | "incomplete")),
        "Gate must be fail or incomplete"
    );
    let minimum_rank = minimum
        .map(|level| severity(level).context("Invalid minimum severity. See --help."))
        .transpose()?;
    let checks = result["checks"].as_array().context("Missing checks")?;
    let mut triggers = Vec::new();
    let mut unknown_severity_ids = Vec::new();
    let mut evaluated = 0;
    for check in checks {
        let verdict = check["verdict"].as_str().context("Missing check verdict")?;
        if matches!(verdict, "pass" | "fail") {
            evaluated += 1;
        }
        let rank = check["severity"]
            .as_str()
            .and_then(|value| severity(&value.to_ascii_lowercase()));
        if rank.is_none() {
            unknown_severity_ids.push(&check["id"]);
        }
        let reason = match (verdict, fail_on, minimum_rank, rank) {
            ("insufficient_evidence", Some("incomplete"), ..) => "insufficient_evidence",
            (_, _, Some(_), None) => "unknown_severity",
            ("fail", Some(_), None, _) => "failed_check",
            ("fail", Some(_), Some(minimum), Some(rank)) if rank >= minimum => "failed_check",
            _ => continue,
        };
        triggers.push(json!({"check_id": check["id"], "reason": reason}));
    }
    if fail_on == Some("incomplete") && evaluated == 0 {
        triggers.push(json!({"check_id": null, "reason": "zero_evaluated_controls"}));
    }
    Ok(json!({
        "fail_on": fail_on,
        "min_severity": minimum,
        "triggered": !triggers.is_empty(),
        "triggers": triggers,
        "unknown_severity_ids": unknown_severity_ids,
    }))
}

pub(super) fn unpack(mut data: Value) -> Value {
    if data["assessment"].is_object() {
        data["assessment"].take()
    } else {
        data
    }
}

pub(super) fn evaluate_saved(result: Value, baseline: Option<Value>) -> Result<Value> {
    let result = unpack(result);
    let baseline = baseline.map(unpack);
    let actions = evidence::next(&result)?;
    let coverage = evidence::coverage(&result)?;
    let diff = baseline
        .as_ref()
        .map(|b| evidence::diff(b, &result))
        .transpose()?;
    Ok(
        json!({"result":result,"baseline":baseline,"actions":actions,"diff":diff,"coverage":coverage}),
    )
}

pub(super) fn assemble(mut manifest: Value, sources: Vec<Value>) -> Result<Value> {
    let observations = manifest
        .as_object_mut()
        .context("Manifest must be a JSON object")?
        .entry("observations")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .context("Manifest observations must be an array")?;
    for mut file in sources {
        if file.is_object() {
            file = file["observations"].take();
        }
        observations.append(file.as_array_mut().context("Missing observations array")?);
    }
    evidence::check(&manifest, false)?;
    Ok(manifest)
}

pub(super) fn field<'a>(input: &'a Value, key: &str) -> Option<&'a str> {
    input[key].as_str().filter(|v| !v.trim().is_empty())
}

fn validate(input: &Value) -> Result<()> {
    let mode = field(input, "mode").unwrap_or("standard");
    ensure!(
        matches!(mode, "standard" | "hardcore"),
        "Mode must be standard or hardcore"
    );
    ensure!(
        mode == "hardcore" || field(input, "local_model").is_none(),
        "--local-model requires --mode hardcore"
    );
    gate(
        &json!({"checks":[]}),
        field(input, "fail_on"),
        field(input, "min_severity"),
    )?;
    Ok(())
}

pub(super) async fn assess(input: &Value, save: bool) -> Result<(Value, Option<String>)> {
    validate(input)?;
    let url = field(input, "url");
    let hardcore = field(input, "mode") == Some("hardcore");
    let local = (!input["bundle"].is_null())
        .then(|| evidence::check(&input["bundle"], hardcore))
        .transpose()?;
    let mut result = if let Some(url) = url {
        match url_check::collect(url)
            .await
            .and_then(|capture| evidence::combine(capture, local, hardcore))
        {
            Ok(result) => result,
            Err(error) => {
                history::record_failure().await?;
                return Err(error);
            }
        }
    } else {
        local.context("Missing HTTPS URL or --bundle FILE")?
    };
    result["gate"] = gate(
        &result,
        field(input, "fail_on"),
        field(input, "min_severity"),
    )?;
    if let Some(model) = field(input, "local_model") {
        let comparison = history::comparable_previous(&result)
            .await
            .ok()
            .flatten()
            .and_then(|previous| evidence::diff(&previous, &result).ok());
        let comparison = comparison.as_ref().filter(|diff| {
            diff["changes"].as_array().is_some_and(|changes| {
                changes.iter().any(|change| {
                    change["status"] != "not_comparable"
                        && change["before"].is_object()
                        && change["after"].is_object()
                })
            })
        });
        review::advise(&mut result, model, comparison).await;
    }
    let id = if save || url.is_some() {
        Some(history::save(&result).await?)
    } else {
        None
    };
    Ok((result, id))
}

async fn preference(name: &str, value: Option<&Value>) -> Result<Value> {
    let pool = history::pool().await?;
    if let Some(value) = value {
        sqlx::query("INSERT INTO preferences(name,data) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET data=excluded.data")
            .bind(name).bind(value.to_string()).execute(&pool).await?;
        return Ok(value.clone());
    }
    let raw: Option<String> = sqlx::query_scalar("SELECT data FROM preferences WHERE name=?")
        .bind(name)
        .fetch_optional(&pool)
        .await?;
    Ok(raw
        .map(|s| serde_json::from_str(&s))
        .transpose()?
        .unwrap_or(Value::Null))
}

pub(super) async fn policy(settings: Option<&Value>) -> Result<Value> {
    if let Some(settings) = settings {
        let mut parsed = json!({});
        for (name, v) in settings.as_object().context("Expected default settings")? {
            ensure!(
                matches!(
                    name.as_str(),
                    "mode" | "fail_on" | "min_severity" | "local_model" | "format"
                ),
                "Unsupported setting"
            );
            if !v.is_null() && v != "" {
                ensure!(
                    v.as_str()
                        .is_some_and(|s| s.len() <= 256 && !s.chars().any(char::is_control)),
                    "Invalid default"
                );
                parsed[name] = v.clone();
            }
        }
        validate(&parsed)?;
        ensure!(
            matches!(
                field(&parsed, "format"),
                None | Some("json" | "csv" | "html" | "markdown" | "junit")
            ),
            "Unknown export format"
        );
        preference("policy", Some(&parsed)).await?;
    }
    let value = preference("policy", None).await?;
    Ok(if value.is_null() { json!({}) } else { value })
}

pub(super) async fn view(id: Option<&str>, offset: usize) -> Result<Value> {
    history::view(id, offset).await
}

pub(super) async fn resolve(id: &str) -> Result<Value> {
    history::resolve(id).await
}

async fn input_view(input: &Value) -> Result<Value> {
    if let Some(id) = field(input, "id") {
        return selected_view(Some(id), 0, field(input, "baseline_id")).await;
    }
    evaluate_saved(
        input["result"].clone(),
        input["baseline"]
            .as_object()
            .map(|_| input["baseline"].clone()),
    )
}

pub(super) async fn selected_view(
    id: Option<&str>,
    offset: usize,
    baseline: Option<&str>,
) -> Result<Value> {
    let mut data = view(id, offset).await?;
    if let Some(before) = baseline.filter(|_| data["result"].is_object()) {
        let prior = resolve(before).await?;
        data["diff"] = evidence::diff(&prior, &data["result"])?;
        data["baseline"] = prior;
        data["baseline_id"] = json!(before);
    }
    Ok(data)
}

pub(super) async fn action(mut input: Value) -> Result<Value> {
    let id = field(&input, "id");
    match field(&input, "action").context("Missing action")? {
        "view" => {
            selected_view(
                id,
                input["offset"]
                    .as_u64()
                    .unwrap_or_default()
                    .min(i64::MAX as u64) as usize,
                field(&input, "baseline_id"),
            )
            .await
        }
        "timeline" => {
            if id.is_none() && input["result"].is_object() {
                return evidence::timeline::summarize(&[unpack(input["result"].take())]);
            }
            history::timeline(id, input["offset"].as_u64().unwrap_or_default().try_into()?).await
        }
        "coverage" => {
            let result = if let Some(id) = id {
                resolve(id).await?
            } else if input["result"].is_object() {
                unpack(input["result"].take())
            } else {
                resolve("latest").await?
            };
            evidence::coverage(&result)
        }
        "version" => Ok(json!({"version":history::version().await?})),
        "search" => {
            history::search(
                field(&input, "search").context("Missing query")?,
                input["offset"].as_u64().unwrap_or_default() as usize,
            )
            .await
        }
        "check" => {
            let (_, id) = assess(&input, true).await?;
            view(id.as_deref(), 0).await
        }
        "save" => {
            let result = unpack(input["result"].take());
            ensure!(
                result["error"].is_null(),
                "Cannot save an error as an assessment"
            );
            evidence::next(&result)?;
            let run = history::save(&result).await?;
            view(Some(&run), 0).await
        }
        "bundle" => {
            let manifest = input["manifest"].take();
            let sources = match input["evidence"].take() {
                Value::Array(v) => v,
                Value::Null => vec![],
                _ => bail!("Expected evidence array"),
            };
            assemble(manifest, sources)
        }
        "account" => {
            let user = field(&input, "user").context("Missing user")?.to_owned();
            let password = field(&input, "password")
                .context("Missing password")?
                .to_owned();
            tokio::task::spawn_blocking(move || {
                auth::create_account(&super::state(), &user, &password)
            })
            .await??;
            Ok(json!({"created":true}))
        }
        "policy" => policy(input.get("settings")).await,
        "review" => {
            history::review(&input).await?;
            let mut current = selected_view(id, 0, field(&input, "baseline_id")).await?;
            current["review_run_id"] = current["id"].clone();
            Ok(current)
        }
        "advise" => {
            let mut current = selected_view(id, 0, field(&input, "baseline_id")).await?;
            ensure!(current["result"].is_object(), "Choose a completed run");
            let model = field(&input, "local_model").context("Specify a local model")?;
            let comparison = current["diff"].as_object().map(|_| current["diff"].clone());
            review::advise(&mut current["result"], model, comparison.as_ref()).await;
            let key = format!(
                "advice:{}",
                current["id"].as_str().context("Missing run ID")?
            );
            preference(&key, Some(&current["result"]["review"])).await?;
            Ok(current)
        }
        "export" | "filter" => {
            let data = input_view(&input).await?;
            let rows = export::select(&data, &input)?;
            if input["action"] == "filter" {
                return Ok(
                    json!({"check_ids":rows.iter().map(|row|&row["id"]).collect::<Vec<_>>()}),
                );
            }
            let content = export::render(&data, rows, field(&input, "format").unwrap_or("json"))?;
            Ok(json!({"content":content}))
        }
        _ => bail!("Unknown workbench action"),
    }
}

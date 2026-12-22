use crate::{auth, evidence};
use anyhow::{Context, Result, ensure};
use serde_json::{Map, Value, json};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{Connection, Executor, SqliteConnection, SqlitePool};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const PAGE_SIZE: i64 = 50;
const FAILURE: &str =
    "The latest URL check could not complete. Select an earlier report or run check again.";

fn options(state: &Path) -> SqliteConnectOptions {
    SqliteConnectOptions::new()
        .filename(state.join("workbench.sqlite"))
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(10))
}

async fn open(state: &Path) -> Result<SqliteConnection> {
    auth::state_dir(state)?;
    // Concurrent first connections can get SQLITE_BUSY while enabling WAL,
    // before SQLite's normal busy timeout covers the schema transaction.
    // Retry only initialization, never a caller's write or review operation.
    let mut delay = Duration::from_millis(10);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        match open_once(state).await {
            Err(error)
                if tokio::time::Instant::now() < deadline
                    && error
                        .downcast_ref::<sqlx::Error>()
                        .and_then(sqlx::Error::as_database_error)
                        .is_some_and(|db| db.code().as_deref() == Some("5")) =>
            {
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_millis(250));
            }
            result => return result,
        }
    }
}

async fn open_once(state: &Path) -> Result<SqliteConnection> {
    let mut db = SqliteConnection::connect_with(&options(state)).await?;
    if sqlx::query_scalar::<_, i64>("PRAGMA user_version")
        .fetch_one(&mut db)
        .await?
        < 2
    {
        let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
        let version = sqlx::query_scalar::<_, i64>("PRAGMA user_version")
            .fetch_one(&mut *tx)
            .await?;
        if version == 0 {
            (&mut *tx)
                .execute(
                    "CREATE TABLE runs (
                    id TEXT NOT NULL UNIQUE,
                    scope TEXT NOT NULL,
                    failed INTEGER NOT NULL,
                    report TEXT NOT NULL
                 );
                 CREATE INDEX runs_scope ON runs(scope, failed, id);
                 CREATE INDEX runs_history ON runs(failed, id);
                 CREATE TABLE review_events (
                    seq INTEGER PRIMARY KEY,
                    run_id TEXT NOT NULL REFERENCES runs(id),
                    check_id TEXT NOT NULL,
                    signature TEXT NOT NULL,
                    event TEXT NOT NULL,
                    legacy_key TEXT UNIQUE
                 );
                 CREATE INDEX review_runs ON review_events(run_id, check_id);",
                )
                .await?;
            migrate(&mut tx, &state.join("url-reports")).await?;
        }
        if version < 2 {
            (&mut *tx).execute(
                "CREATE TABLE IF NOT EXISTS preferences (name TEXT PRIMARY KEY, data TEXT NOT NULL);
                 CREATE TABLE preference_changes (version INTEGER NOT NULL);
                 INSERT INTO preference_changes VALUES (0);
                 CREATE TRIGGER preference_added AFTER INSERT ON preferences
                 BEGIN UPDATE preference_changes SET version = version + 1; END;
                 CREATE TRIGGER preference_updated AFTER UPDATE ON preferences
                 BEGIN UPDATE preference_changes SET version = version + 1; END;
                 CREATE TRIGGER preference_removed AFTER DELETE ON preferences
                 BEGIN UPDATE preference_changes SET version = version + 1; END;",
            )
            .await?;
            initialize_search(&mut tx).await?;
            sqlx::query("PRAGMA user_version = 2")
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
    }
    Ok(db)
}

async fn initialize_search(db: &mut SqliteConnection) -> Result<()> {
    let result = sqlx::query(
        "CREATE VIRTUAL TABLE run_search
         USING fts5(report, content='runs', content_rowid='rowid', tokenize='trigram')",
    )
    .execute(&mut *db)
    .await;
    if let Err(error) = result {
        let unavailable = error.as_database_error().is_some_and(|error| {
            let message = error.message();
            message.contains("no such module: fts5")
                || message.contains("no such tokenizer: trigram")
        });
        if unavailable {
            return Ok(());
        }
        return Err(error.into());
    }
    db.execute(
        "INSERT INTO run_search(run_search) VALUES ('rebuild');
         CREATE TRIGGER index_run AFTER INSERT ON runs BEGIN
             INSERT INTO run_search(rowid, report) VALUES (new.rowid, new.report);
         END;",
    )
    .await?;
    Ok(())
}

pub(super) async fn pool() -> Result<SqlitePool> {
    let state = super::state();
    open(&state).await?.close().await?;
    Ok(SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(options(&state))
        .await?)
}

async fn migrate(db: &mut SqliteConnection, directory: &Path) -> Result<()> {
    let paths = match fs::read_dir(directory) {
        Ok(paths) => paths,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    for entry in paths {
        let entry = entry?;
        let path = entry.path();
        if !entry.file_type()?.is_file() || path.extension().is_none_or(|ext| ext != "json") {
            continue;
        }
        let Some(id) = path.file_stem().and_then(|stem| stem.to_str()) else {
            continue;
        };
        let file = fs::File::open(&path)?;
        let Ok(report) = serde_json::from_reader::<_, Value>(std::io::BufReader::new(file)) else {
            continue;
        };
        if report["error"].is_string() || evidence::next(&report).is_ok() {
            insert_run(db, id, &report).await?;
        }
    }
    Ok(())
}

fn scope(report: &Value) -> String {
    json!([
        report["project"],
        report["environment"],
        report["source"]["endpoint"]
    ])
    .to_string()
}

async fn insert_run(db: &mut SqliteConnection, id: &str, report: &Value) -> Result<()> {
    sqlx::query("INSERT INTO runs (id, scope, failed, report) VALUES (?, ?, ?, ?)")
        .bind(id)
        .bind(scope(report))
        .bind(report["error"].is_string())
        .bind(report.to_string())
        .execute(db)
        .await?;
    Ok(())
}

pub(super) async fn record_failure() -> Result<()> {
    save(&json!({"error": FAILURE})).await?;
    Ok(())
}

pub(super) async fn save(report: &Value) -> Result<String> {
    if !report["error"].is_string() {
        evidence::next(report)?;
    }
    let state = super::state();
    let mut db = open(&state).await?;
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let time = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let id = format!("{time:032}-{}", auth::token());
    insert_run(&mut tx, &id, report).await?;

    let directory = state.join("url-reports");
    auth::state_dir(&directory)?;
    let temp = directory.join(format!("{id}.tmp"));
    let path = directory.join(format!("{id}.json"));
    let publish = || -> Result<()> {
        let mut file = fs::File::create_new(&temp)?;
        serde_json::to_writer(&mut file, report)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, &path)?;
        Ok(())
    };
    if let Err(error) = publish() {
        let _ = fs::remove_file(temp);
        return Err(error).context("Could not save the compatibility report");
    }
    if let Err(error) = tx.commit().await {
        let _ = fs::remove_file(path);
        return Err(error).context("Could not commit the workbench run");
    }
    Ok(id)
}

async fn read_version(db: &mut SqliteConnection) -> Result<Value> {
    let (runs, reviews, preferences): (i64, i64, i64) = sqlx::query_as(
        "SELECT
            (SELECT COALESCE(MAX(rowid), 0) FROM runs),
            (SELECT COALESCE(MAX(seq), 0) FROM review_events),
            (SELECT version FROM preference_changes)",
    )
    .fetch_one(db)
    .await?;
    Ok(json!(format!("{runs}:{reviews}:{preferences}")))
}

pub(super) async fn version() -> Result<Value> {
    read_version(&mut open(&super::state()).await?).await
}

pub(super) async fn view(selected: Option<&str>, offset: usize) -> Result<Value> {
    read_view(&mut open(&super::state()).await?, selected, offset).await
}

type HistoryEntry = (String, String, String, String);
const HISTORY_COLUMNS: &str =
    "id, json_extract(report, '$.project'), json_extract(report, '$.build_id'),
     json_extract(report, '$.environment')";

fn history_entries(rows: Vec<HistoryEntry>) -> Vec<Value> {
    rows.into_iter()
        .map(|(id, project, build, environment)| {
            json!({"id":id,"project":project,"build_id":build,"environment":environment})
        })
        .collect()
}

pub(super) async fn search(term: &str, offset: usize) -> Result<Value> {
    search_in(&mut open(&super::state()).await?, term, offset).await
}

async fn search_in(db: &mut SqliteConnection, term: &str, offset: usize) -> Result<Value> {
    let mut tx = db.begin().await?;
    let term = term.trim();
    let indexed = term.chars().count() >= 3
        && sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name = 'run_search')",
        )
        .fetch_one(&mut *tx)
        .await?;
    let (condition, query) = if indexed {
        (
            "rowid IN (SELECT rowid FROM run_search WHERE run_search MATCH ?)",
            format!("\"{}\"", term.replace('"', "\"\"")),
        )
    } else {
        ("instr(lower(report), lower(?)) > 0", term.to_owned())
    };
    let rows = sqlx::query_as::<_, HistoryEntry>(&format!(
        "SELECT {HISTORY_COLUMNS} FROM runs WHERE failed = 0 AND {condition}
         ORDER BY id DESC LIMIT ? OFFSET ?"
    ))
    .bind(&query)
    .bind(PAGE_SIZE)
    .bind(i64::try_from(offset).unwrap_or(i64::MAX))
    .fetch_all(&mut *tx)
    .await?;
    let total: i64 = sqlx::query_scalar(&format!(
        "SELECT COUNT(*) FROM runs WHERE failed = 0 AND {condition}"
    ))
    .bind(query)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(json!({"history":history_entries(rows),"total":total}))
}

type RunRow = (String, String, String, bool, Option<String>);
const RUN_COLUMNS: &str = "r.id, r.scope, r.report, r.failed, (SELECT data FROM preferences WHERE name = 'advice:' || r.id)";

async fn lookup_run(db: &mut SqliteConnection, selected: Option<&str>) -> Result<Option<RunRow>> {
    let run = match selected {
        None | Some("latest") => {
            sqlx::query_as(&format!(
                "SELECT {RUN_COLUMNS} FROM runs r ORDER BY r.id DESC LIMIT 1"
            ))
            .fetch_optional(db)
            .await?
        }
        Some("previous") => {
            sqlx::query_as(&format!(
                "WITH latest AS (SELECT id, scope, failed FROM runs ORDER BY id DESC LIMIT 1)
             SELECT {RUN_COLUMNS} FROM runs r JOIN latest
             WHERE r.failed = 0 AND r.id < latest.id
             AND (latest.failed = 1 OR r.scope = latest.scope)
             ORDER BY r.id DESC LIMIT 1"
            ))
            .fetch_optional(db)
            .await?
        }
        Some(id) => Some(
            sqlx::query_as(&format!("SELECT {RUN_COLUMNS} FROM runs r WHERE r.id = ?"))
                .bind(id)
                .fetch_optional(db)
                .await?
                .context("Unknown report")?,
        ),
    };
    Ok(run)
}

fn report_with_advice(report: &str, advice: Option<&str>) -> Result<Value> {
    let mut result: Value = serde_json::from_str(report)?;
    if let Some(advice) = advice {
        let review: Value = serde_json::from_str(advice)?;
        if !review.is_null() {
            result["review"] = review;
        }
    }
    Ok(result)
}

pub(super) async fn resolve(id: &str) -> Result<Value> {
    resolve_in(&mut open(&super::state()).await?, id).await
}

async fn resolve_in(db: &mut SqliteConnection, id: &str) -> Result<Value> {
    let (_, _, report, _, advice) = lookup_run(db, Some(id))
        .await?
        .filter(|(_, _, _, failed, _)| !failed)
        .context("No completed report for this run")?;
    report_with_advice(&report, advice.as_deref())
}

async fn read_view(
    db: &mut SqliteConnection,
    selected: Option<&str>,
    offset: usize,
) -> Result<Value> {
    let mut tx = db.begin().await?;
    let version = read_version(&mut tx).await?;
    let history = sqlx::query_as::<_, HistoryEntry>(&format!(
        "SELECT {HISTORY_COLUMNS} FROM runs WHERE failed = 0 ORDER BY id DESC LIMIT ? OFFSET ?"
    ))
    .bind(PAGE_SIZE)
    .bind(i64::try_from(offset).unwrap_or(i64::MAX))
    .fetch_all(&mut *tx)
    .await?;
    let history = history_entries(history);
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM runs WHERE failed = 0")
        .fetch_one(&mut *tx)
        .await?;
    let run = lookup_run(&mut tx, selected).await?;
    let mut view = json!({
        "id":null,"error":null,"result":null,"baseline":null,"actions":[],
        "diff":null,"history":history,"total":total,"version":version,
        "reviews":{},"lifecycle":{}
    });
    if let Some((id, scope, report, failed, advice)) = run {
        let result = report_with_advice(&report, advice.as_deref())?;
        view["id"] = json!(id);
        if failed {
            view["error"] = result["error"].clone();
        } else {
            let reviews = read_reviews(&mut tx, &scope, &id).await?;
            let mut lifecycle = Lifecycle::default();
            let mut baseline = None;
            let mut cursor = String::new();
            loop {
                let earlier: Vec<(String, String)> = sqlx::query_as(
                    "SELECT id, report FROM runs WHERE scope = ? AND failed = 0
                     AND id < ? AND id > ? ORDER BY id LIMIT ?",
                )
                .bind(&scope)
                .bind(&id)
                .bind(&cursor)
                .bind(PAGE_SIZE)
                .fetch_all(&mut *tx)
                .await?;
                let last = earlier.len() < PAGE_SIZE as usize;
                for (run_id, report) in earlier {
                    let report = serde_json::from_str(&report)?;
                    lifecycle.apply(&report, &Value::Null);
                    baseline = Some(report);
                    cursor = run_id;
                }
                if last {
                    break;
                }
            }
            let mut events = Map::new();
            let mut current_reviews = Map::new();
            for (check_id, list) in reviews {
                if let Some((signature, event)) = list.last() {
                    let decision = match find_check(&result, &check_id) {
                        Some(check) if *signature == review_signature(&result, check) => {
                            event["decision"].clone()
                        }
                        _ => json!("reopen"),
                    };
                    current_reviews.insert(check_id.clone(), decision);
                }
                events.insert(
                    check_id,
                    json!(list.into_iter().map(|(_, event)| event).collect::<Vec<_>>()),
                );
            }
            view["lifecycle"] = lifecycle.apply(&result, &Value::Object(current_reviews));
            view["reviews"] = Value::Object(events);
            let assessment = super::workbench::evaluate_saved(result, baseline)?;
            for key in ["result", "baseline", "actions", "diff"] {
                view[key] = assessment[key].clone();
            }
        }
    }
    tx.commit().await?;
    Ok(view)
}

fn checks(report: &Value) -> impl Iterator<Item = &Value> {
    report["checks"].as_array().into_iter().flatten()
}

fn find_check<'a>(report: &'a Value, id: &str) -> Option<&'a Value> {
    checks(report).find(|check| check["id"] == id)
}

fn review_signature(report: &Value, check: &Value) -> String {
    json!([
        report["ruleset_version"],
        check["rule_version"],
        check["expected"],
        check["verdict"],
        check["observed"],
        check["reason"]
    ])
    .to_string()
}

fn policy_signature(report: &Value, check: &Value) -> String {
    json!([
        report["ruleset_version"],
        check["rule_version"],
        check["expected"]
    ])
    .to_string()
}

struct Finding {
    failure: Value,
    build: Value,
    revision: Value,
    closure: Option<i64>,
    fixed: bool,
}

#[derive(Default)]
struct Lifecycle(BTreeMap<String, BTreeMap<String, Finding>>);

impl Lifecycle {
    fn apply(&mut self, report: &Value, decisions: &Value) -> Value {
        let mut state = Map::new();
        for check in checks(report) {
            let Some(id) = check["id"].as_str() else {
                continue;
            };
            let policies = self.0.entry(id.to_owned()).or_default();
            let policy = policy_signature(report, check);
            let capture = check["captured_at"].as_i64();
            let status = match check["verdict"].as_str() {
                Some("fail") => {
                    let status = match policies.get(&policy) {
                        Some(prior) if prior.fixed => "regressed",
                        Some(_) => "persistent",
                        None => "open",
                    };
                    let stale = policies.get(&policy).is_some_and(|prior| {
                        prior
                            .closure
                            .is_some_and(|time| capture.is_none_or(|capture| capture <= time))
                            || prior.failure["captured_at"]
                                .as_i64()
                                .is_some_and(|time| capture.is_none_or(|capture| capture < time))
                    });
                    if !stale {
                        policies.insert(
                            policy,
                            Finding {
                                failure: check.clone(),
                                build: report["build_id"].clone(),
                                revision: report["revision"].clone(),
                                closure: None,
                                fixed: false,
                            },
                        );
                    }
                    if stale { "unverified" } else { status }
                }
                Some("pass") => {
                    if let Some(prior) = policies.get_mut(&policy) {
                        if evidence::classify(
                            Some(&prior.failure),
                            Some(check),
                            prior.build != report["build_id"],
                            prior.revision == report["revision"],
                        )
                        .0 == "verified_fixed"
                            && prior
                                .closure
                                .is_none_or(|time| capture.is_some_and(|capture| capture >= time))
                        {
                            prior.fixed = true;
                            prior.closure = capture;
                            "verified_fixed"
                        } else {
                            "unverified"
                        }
                    } else {
                        "passing"
                    }
                }
                _ => "unverified",
            };
            let status = if matches!(status, "passing" | "verified_fixed")
                && policies.values().any(|finding| !finding.fixed)
            {
                "unverified"
            } else {
                status
            };
            state.insert(id.to_owned(), lifecycle_status(status, &decisions[id]));
        }
        for (id, policies) in &self.0 {
            if policies.values().any(|finding| !finding.fixed) {
                state
                    .entry(id.clone())
                    .or_insert_with(|| lifecycle_status("unverified", &decisions[id]));
            }
        }
        Value::Object(state)
    }
}

fn lifecycle_status(status: &str, decision: &Value) -> Value {
    json!({"status":status,"decision":decision.as_str().unwrap_or("unreviewed")})
}

type Reviews = BTreeMap<String, Vec<(String, Value)>>;

async fn read_reviews(db: &mut SqliteConnection, scope: &str, id: &str) -> Result<Reviews> {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT e.check_id, e.signature, e.event FROM review_events e
         JOIN runs r ON e.run_id = r.id WHERE r.scope = ? AND r.id <= ?
         ORDER BY e.legacy_key IS NULL, e.seq",
    )
    .bind(scope)
    .bind(id)
    .fetch_all(db)
    .await?;
    let mut reviews = Reviews::new();
    for (id, signature, event) in rows {
        reviews
            .entry(id)
            .or_default()
            .push((signature, serde_json::from_str(&event)?));
    }
    Ok(reviews)
}

fn required<'a>(input: &'a Value, key: &str, max: usize) -> Result<&'a str> {
    input[key]
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty() && text.chars().count() <= max)
        .with_context(|| format!("Invalid {key}"))
}

fn decision(input: &Value) -> Result<&str> {
    let decision = required(input, "decision", 32)?;
    ensure!(
        matches!(
            decision,
            "confirmed" | "false_positive" | "accepted_risk" | "awaiting_verification"
        ),
        "Invalid decision"
    );
    Ok(decision)
}

async fn insert_event(
    db: &mut SqliteConnection,
    run_id: &str,
    check_id: &str,
    signature: &str,
    event: &Value,
    legacy_key: Option<&str>,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO review_events (run_id, check_id, signature, event, legacy_key)
         VALUES (?, ?, ?, ?, ?) ON CONFLICT(legacy_key) DO NOTHING",
    )
    .bind(run_id)
    .bind(check_id)
    .bind(signature)
    .bind(event.to_string())
    .bind(legacy_key)
    .execute(db)
    .await?;
    Ok(())
}

pub(super) async fn review(input: &Value) -> Result<()> {
    add_review(&mut open(&super::state()).await?, input).await
}

async fn add_review(db: &mut SqliteConnection, input: &Value) -> Result<()> {
    let id = required(input, "id", 255)?;
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let (scope, report): (String, String) =
        sqlx::query_as("SELECT scope, report FROM runs WHERE id = ? AND failed = 0")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?
            .context("Unknown report")?;
    let report: Value = serde_json::from_str(&report)?;
    if let Some(legacy) = input.get("legacy") {
        migrate_reviews(&mut tx, legacy, &report).await?;
        tx.commit().await?;
        return Ok(());
    }
    let decision = decision(input)?;
    let author = required(input, "author", 100)?;
    let rationale = required(input, "rationale", 2500)?;
    let review_date = match input.get("review_date").filter(|date| !date.is_null()) {
        Some(date) => {
            let value = date.as_str().context("Invalid review date")?;
            ensure!(
                value.is_empty()
                    || sqlx::query_scalar::<_, Option<String>>("SELECT date(?, '+0 days')")
                        .bind(value)
                        .fetch_one(&mut *tx)
                        .await?
                        .as_deref()
                        == Some(value),
                "Invalid review date"
            );
            value
        }
        None => "",
    };
    let selected = input["check_ids"].as_array().context("Missing check IDs")?;
    ensure!(!selected.is_empty(), "Select at least one check");
    let reviews = read_reviews(&mut tx, &scope, id).await?;
    let at: String = sqlx::query_scalar("SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now')")
        .fetch_one(&mut *tx)
        .await?;
    let mut seen = BTreeSet::new();
    for key in selected {
        let key = key.as_str().context("Invalid check ID")?;
        let check = find_check(&report, key).with_context(|| format!("Unknown check {key}"))?;
        if !seen.insert(key) {
            continue;
        }
        let signature = review_signature(&report, check);
        let old = match reviews.get(key).and_then(|events| events.last()) {
            Some((prior, event)) if *prior == signature => event["decision"].clone(),
            Some(_) => json!("reopen"),
            None => json!("unreviewed"),
        };
        let event = json!({"author":author,"rationale":rationale,"decision":decision,
            "at":at,"build":report["build_id"],"reviewDate":review_date,"old":old});
        insert_event(&mut tx, id, key, &signature, &event, None).await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn migrate_reviews(db: &mut SqliteConnection, legacy: &Value, report: &Value) -> Result<()> {
    let Some(reviews) = legacy["reviews"].as_object() else {
        return Ok(());
    };
    let base = json!([report["project"], report["environment"]]).to_string();
    let runs: Vec<(String, String)> = sqlx::query_as(
        "SELECT id, report FROM runs WHERE failed = 0
         AND json_extract(report,'$.project') = ? AND json_extract(report,'$.environment') = ?",
    )
    .bind(report["project"].as_str())
    .bind(report["environment"].as_str())
    .fetch_all(&mut *db)
    .await?;
    let runs: Vec<_> = runs
        .into_iter()
        .map(|(id, value)| Ok((id, serde_json::from_str::<Value>(&value)?)))
        .collect::<Result<_>>()?;
    for (key, events) in reviews {
        let Ok([scope_key, check_id]) = serde_json::from_str::<[String; 2]>(key) else {
            continue;
        };
        if scope_key != base {
            continue;
        }
        for event in events.as_array().into_iter().flatten() {
            if decision(event).is_err()
                || required(event, "author", 100).is_err()
                || required(event, "rationale", 2500).is_err()
                || !event["at"].is_string()
            {
                continue;
            }
            let mut matches = runs.iter().filter_map(|(id, result)| {
                let check = find_check(result, &check_id)?;
                let signature = json!([
                    check["rule_version"],
                    check["expected"],
                    check["verdict"],
                    check["observed"],
                    check["reason"]
                ])
                .to_string();
                (result["build_id"] == event["build"] && event["signature"] == signature)
                    .then_some((id, result, check))
            });
            let Some((id, result, check)) = matches.next() else {
                continue;
            };
            if matches.next().is_some() || scope(result) != scope(report) {
                continue;
            }
            let legacy_key = json!([id, check_id, event]).to_string();
            let mut entry = Map::new();
            for field in [
                "author",
                "rationale",
                "decision",
                "at",
                "build",
                "reviewDate",
                "old",
            ] {
                entry.insert(field.to_owned(), event[field].clone());
            }
            insert_event(
                db,
                id,
                &check_id,
                &review_signature(result, check),
                &Value::Object(entry),
                Some(&legacy_key),
            )
            .await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;

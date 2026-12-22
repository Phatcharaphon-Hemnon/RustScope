use super::*;

#[test]
fn ledger_operations_can_run_in_request_handlers() {
    fn needs_send<T: Send>(_: T) {}
    let payload = json!({});
    needs_send(save(&payload));
    needs_send(view(None, 0));
    needs_send(resolve("latest"));
    needs_send(review(&payload));
    needs_send(search("example", 0));
    needs_send(pool());
}

#[tokio::test]
async fn previous_uses_latest_scope_or_precedes_a_failed_capture() {
    let state = std::env::temp_dir().join(format!("rustscope-workbench-{}", auth::token()));
    let mut db = open(&state).await.unwrap();
    let first = release(41);
    let latest = release(42);
    let mut unrelated = first.clone();
    unrelated["source"] = json!({"endpoint":"another-endpoint"});
    insert_run(&mut db, "01", &first).await.unwrap();
    assert_eq!(
        read_view(&mut db, Some("previous"), 0).await.unwrap()["id"],
        Value::Null
    );
    insert_run(&mut db, "02", &unrelated).await.unwrap();
    insert_run(&mut db, "03", &latest).await.unwrap();
    assert_eq!(
        read_view(&mut db, Some("previous"), 0).await.unwrap()["id"],
        "01"
    );

    let advice = json!({"status":"available","advice":[]});
    sqlx::query("INSERT INTO preferences VALUES ('advice:01', ?)")
        .bind(advice.to_string())
        .execute(&mut db)
        .await
        .unwrap();
    assert_eq!(
        resolve_in(&mut db, "previous").await.unwrap()["review"],
        advice
    );
    insert_run(&mut db, "04", &json!({"error":FAILURE}))
        .await
        .unwrap();
    assert!(resolve_in(&mut db, "latest").await.is_err());
    assert_eq!(resolve_in(&mut db, "previous").await.unwrap(), latest);
    db.close().await.unwrap();
    fs::remove_dir_all(state).unwrap();
}

fn release(number: u8) -> Value {
    let source = match number {
        41 => include_str!("../../../examples/release-41.json"),
        42 => include_str!("../../../examples/release-42.json"),
        _ => unreachable!(),
    };
    evidence::check(&serde_json::from_str(source).unwrap(), false).unwrap()
}

#[test]
fn missing_evidence_retains_failure_and_only_fresh_evidence_closes_it() {
    let failed = release(41);
    let fixed = release(42);
    let check_id = evidence::diff(&failed, &fixed).unwrap()["changes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|change| change["status"] == "verified_fixed")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut missing = fixed.clone();
    missing["checks"]
        .as_array_mut()
        .unwrap()
        .retain(|check| check["id"] != check_id);
    let mut stale = fixed.clone();
    let old = find_check(&failed, &check_id).unwrap();
    let stale_check = stale["checks"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|check| check["id"] == check_id)
        .unwrap();
    stale_check["observation_ref"] = old["observation_ref"].clone();

    let mut timeline = Timeline::default();
    let mut apply = |id: &str, report: &Value| {
        let entry = timeline.apply(&json!(id), report).unwrap();
        lifecycle_statuses(&entry, &Map::new())
    };
    apply("01", &failed);
    assert_eq!(apply("02", &missing)[&check_id]["status"], "unverified");
    assert_eq!(apply("03", &stale)[&check_id]["status"], "unverified");
    assert_eq!(apply("04", &fixed)[&check_id]["status"], "verified_fixed");
    let mut regression = failed;
    regression["build_id"] = json!("43");
    let candidate = regression["checks"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|check| check["id"] == check_id)
        .unwrap();
    candidate["captured_at"] = json!(
        find_check(&fixed, &check_id).unwrap()["captured_at"]
            .as_i64()
            .unwrap_or_default()
            + 1
    );
    assert_eq!(apply("05", &regression)[&check_id]["status"], "regressed");
}

#[tokio::test]
async fn migrates_once_and_appends_reviews_visible_in_other_connections() {
    let state = std::env::temp_dir().join(format!("rustscope-workbench-{}", auth::token()));
    let dir = state.join("url-reports");
    auth::state_dir(&dir).unwrap();
    let path = dir.join("01-legacy.json");
    let failed = release(41);
    fs::write(&path, failed.to_string()).unwrap();
    let (first, second) = tokio::join!(open(&state), open(&state));
    let mut first = first.unwrap();
    let mut second = second.unwrap();
    let before = read_version(&mut first).await.unwrap();
    assert_eq!(read_version(&mut second).await.unwrap(), before);

    let check_id = "A02-02/accounts-https";
    for decision in ["confirmed", "awaiting_verification"] {
        add_review(
            &mut first,
            &json!({"id":"01-legacy","check_ids":[check_id],
                    "author":"Reviewer","rationale":"Evidence checked","decision":decision}),
        )
        .await
        .unwrap();
    }
    let result = read_view(&mut second, Some("01-legacy"), 0).await.unwrap();
    assert_eq!(result["total"], 1);
    assert_ne!(result["version"], before);
    assert_eq!(result["reviews"][check_id][1]["old"], "confirmed");
    assert!(path.is_file());

    let search = search_in(&mut second, "responses/accounts-41", 0)
        .await
        .unwrap();
    assert_eq!(search["total"], 1);
    assert_eq!(search["history"][0]["id"], "01-legacy");
    assert_eq!(
        search_in(&mut second, "xyz\"(", 0).await.unwrap()["total"],
        0
    );
    sqlx::query("INSERT INTO preferences VALUES ('defaults', '{}')")
        .execute(&mut first)
        .await
        .unwrap();
    assert_ne!(read_version(&mut second).await.unwrap(), result["version"]);
    first.close().await.unwrap();
    second.close().await.unwrap();
    fs::remove_dir_all(state).unwrap();
}

#[tokio::test]
async fn timeline_keeps_pending_failure_across_pages() {
    let state = std::env::temp_dir().join(format!("rustscope-workbench-{}", auth::token()));
    let mut db = open(&state).await.unwrap();
    let mut failed = release(41);
    let mut fixed = release(42);
    let id = evidence::diff(&failed, &fixed).unwrap()["changes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|change| change["status"] == "verified_fixed")
        .unwrap()["id"]
        .clone();
    for report in [&mut failed, &mut fixed] {
        report["checks"]
            .as_array_mut()
            .unwrap()
            .retain(|check| check["id"] == id);
    }
    let mut missing = fixed.clone();
    missing["checks"] = json!([]);
    insert_run(&mut db, "000", &failed).await.unwrap();
    for index in 1..=50 {
        insert_run(&mut db, &format!("{index:03}"), &missing)
            .await
            .unwrap();
    }
    insert_run(&mut db, "051", &fixed).await.unwrap();
    let first = timeline_in(&mut db, Some("051"), 0).await.unwrap();
    let second = timeline_in(&mut db, Some("051"), 50).await.unwrap();
    assert_eq!(first["next_offset"], 50);
    assert_eq!(first["runs"][0]["changes"][0]["status"], "verified_fixed");
    assert_eq!(first["runs"][1]["pending"][0]["run_id"], "000");
    assert_eq!(second["runs"][0]["pending"][0]["id"], id);
    assert_eq!(second["runs"][1]["id"], "000");
    assert_eq!(second["next_offset"], Value::Null);
    db.close().await.unwrap();
    fs::remove_dir_all(state).unwrap();
}

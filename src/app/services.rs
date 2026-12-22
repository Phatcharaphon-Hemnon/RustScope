use crate::{
    auth,
    llm::{self, Analysis, Settings},
    model::{HarEntry, Project},
    report::{INSUFFICIENT, Report, assessment_scope, rule_owasp_category},
    storage::Store,
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;

pub(super) async fn create_project(store: &Store, user: &str, id: &str) -> Result<()> {
    ensure!(
        auth::label(id),
        "Project ID must use 1–80 bytes of letters, numbers, periods, hyphens or underscores"
    );
    let project = Project {
        id: id.into(),
        name: id.into(),
        base: String::new(),
        expires: 0,
        challenge: String::new(),
        verified: false,
        demo: false,
        upgrade: false,
    };
    store
        .create(user, &project)
        .await
        .context("Could not create project; check that its ID is unused")
}

pub(super) async fn member(
    store: &Store,
    dir: &Path,
    user: &str,
    project: &str,
    member: &str,
    role: &str,
) -> Result<()> {
    ensure!(
        member != user && auth::account_exists(dir, member),
        "Choose an existing account other than the owner"
    );
    store.member(user, project, member, role).await
}

pub(super) async fn history(
    store: &Store,
    user: &str,
    project: &str,
) -> Result<Vec<(i64, String)>> {
    store.history_rows(user, project, -1, 0).await
}

pub(super) fn report_number(id: &str, prefix: &str) -> Result<i64> {
    id.strip_prefix(prefix)
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|value| *value > 0 && id == format!("{prefix}{value}"))
        .context("Use a report ID from rustscope history")
}

pub(super) async fn archive(store: &Store, user: &str, project: &str, id: &str) -> Result<Value> {
    let mut data = if let Some(scan_id) = id.strip_prefix("s:") {
        let scan = store
            .scans(user, project)
            .await?
            .into_iter()
            .find(|scan| scan.id == scan_id)
            .context("Assessment archive not found")?;
        let reviews = store.reviews(user, project, scan_id).await?;
        let resource = url::Url::parse(&scan.target)
            .ok()
            .filter(|url| matches!(url.scheme(), "http" | "https") && url.has_host())
            .map(|url| {
                let path = hex::encode(Sha256::digest(url.path().as_bytes()));
                format!("{} (path/{path})", url.origin().ascii_serialization())
            })
            .unwrap_or_else(|| "[redacted]".into());
        json!({
            "report_id": id, "project_id": project, "type": "live_assessment",
            "status": scan.status, "release": scan.release, "environment": scan.environment,
            "resource": resource, "assessed_at": scan.observed_at,
            "deterministic_findings": scan.results, "reviewer_decisions": reviews, "ai_guidance": null,
        })
    } else {
        let review = report_number(id, "h:")?;
        let report = store.header_review(user, project, review).await?;
        let mut data = json!({
            "report_id": id, "project_id": project, "type": "header_review",
            "http_status": report.status, "assessed_at": report.assessed_at, "resource": report.target,
            "deterministic_findings": report.observations,
            "ai_guidance": store.guidance(user, project, review).await?,
        });
        if let Some(summary) = report.har {
            data["type"] = json!(if summary.browser {
                "browser_capture_archive"
            } else {
                "har_archive"
            });
            data["recorded_entries"] = json!(
                store
                    .har_entries(review, 0, summary.total)
                    .await?
                    .into_iter()
                    .map(|entry| match entry {
                        HarEntry::Reviewed {
                            method,
                            status,
                            target,
                            observations,
                        } => json!({
                            "Reviewed": {"method": method, "status": status, "target": target,
                                "deterministic_findings": observations}
                        }),
                        HarEntry::Skipped(reason) => json!({"Skipped": reason}),
                    })
                    .collect::<Vec<_>>()
            );
            data["archive_summary"] = json!(summary);
        }
        data
    };
    annotate_rules(&mut data["deterministic_findings"], "rule");
    if let Some(entries) = data
        .get_mut("recorded_entries")
        .and_then(Value::as_array_mut)
    {
        for entry in entries {
            if let Some(reviewed) = entry.get_mut("Reviewed") {
                annotate_rules(&mut reviewed["deterministic_findings"], "rule");
            }
        }
    }
    if let Some(decisions) = data.get_mut("reviewer_decisions") {
        annotate_rules(decisions, "rule");
    }
    if let Some(guidance) = data
        .get_mut("ai_guidance")
        .filter(|value| value.is_object())
    {
        guidance["historical"] = json!(true);
        annotate_rules(&mut guidance["items"], "rule_id");
    }
    data["supported_categories"] = supported_categories();
    Ok(data)
}

fn annotate_rules(data: &mut Value, key: &str) {
    if let Some(items) = data.as_array_mut() {
        for item in items {
            let category = item[key].as_str().and_then(rule_owasp_category);
            item["owasp_category"] = json!(category);
            item["assessment_scope"] = json!(assessment_scope(category));
        }
    }
}

pub(super) fn supported_categories() -> Value {
    json!(
        crate::domain::SUPPORTED_OWASP_CATEGORIES.map(|(id, title)| json!({"id":id,"title":title}))
    )
}

pub(super) fn structured(id: &str, report: &Report, analysis: Option<&Analysis>) -> Value {
    let mut guidance = json!(analysis);
    if let Some(analysis) = analysis {
        guidance["historical"] = json!(analysis.scope_version.is_none());
        for (item, advice) in guidance["guidance"]["findings"]
            .as_array_mut()
            .into_iter()
            .flatten()
            .zip(&analysis.guidance.findings)
        {
            let finding = advice
                .finding
                .checked_sub(1)
                .and_then(|index| report.findings.get(index));
            item["owasp_category"] = json!(finding.and_then(|finding| finding.owasp_category()));
            item["assessment_scope"] =
                json!(finding.map_or("unclassified", |finding| finding.assessment_scope()));
        }
    }
    let mut exported = json!({
        "report_id": id,
        "title": report.title,
        "coverage": report.coverage(),
        "supported_categories": supported_categories(),
        "http_responses": report.http_responses,
        "existing_findings": report.findings.iter().enumerate().map(|(index, finding)| json!({
            "finding": index + 1,
            "title": finding.title,
            "rule_id": finding.rule_id,
            "recorded_category": finding.category,
            "owasp_category": finding.owasp_category(),
            "assessment_scope": finding.assessment_scope(),
            "recorded_severity": finding.severity,
            "supporting_evidence": finding.evidence,
            "remediation_priority": (finding.assessment_scope() == "in_scope").then(|| finding.severity.priority()),
        })).collect::<Vec<_>>(),
        "limitations": INSUFFICIENT,
        "ai_guidance": guidance,
    });
    if let Some(assessment) = &report.assessment {
        exported["assessment"] = assessment.clone();
    }
    exported
}

pub(super) async fn export(store: &Store, user: &str, project: &str, id: &str) -> Result<Value> {
    let analysis = store.analysis(user, project, id).await?;
    if id.starts_with("i:") {
        let report = store
            .imported(user, project, report_number(id, "i:")?)
            .await?;
        return Ok(structured(id, &report, analysis.as_ref()));
    }
    let mut archive = archive(store, user, project, id).await?;
    archive["coverage"] = Report::archived_coverage(&archive);
    if let Some(analysis) = analysis {
        archive["analysis"] = structured(id, &Report::archive(&archive), Some(&analysis));
    }
    Ok(archive)
}

pub(super) async fn analysis_input(
    store: &Store,
    user: &str,
    project: &str,
    id: &str,
) -> Result<(Report, Option<Value>)> {
    if id.starts_with("i:") {
        return Ok((
            store
                .imported(user, project, report_number(id, "i:")?)
                .await?,
            None,
        ));
    }
    let archive = archive(store, user, project, id).await?;
    Ok((
        Report::archive(&archive),
        archive
            .get("ai_guidance")
            .filter(|value| !value.is_null())
            .cloned(),
    ))
}

pub(super) fn fingerprint(report: &Report, settings: &Settings) -> Result<String> {
    let mut hash = Sha256::new();
    hash.update(b"rustscope-analysis-owasp-six-v1");
    let mut writer = HashWriter(&mut hash);
    serde_json::to_writer(&mut writer, settings)?;
    serde_json::to_writer(&mut writer, report)?;
    Ok(hex::encode(hash.finalize()))
}

struct HashWriter<'a>(&'a mut Sha256);

impl std::io::Write for HashWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(super) struct AnalysisRequest<'a> {
    pub user: &'a str,
    pub project: &'a str,
    pub id: &'a str,
    pub report: &'a Report,
    pub settings: &'a Settings,
    pub key: Option<&'a str>,
    pub regenerate: bool,
}

pub(super) async fn generate(store: &Store, request: AnalysisRequest<'_>) -> Result<Analysis> {
    let AnalysisRequest {
        user,
        project,
        id,
        report,
        settings,
        key,
        regenerate,
    } = request;
    store.owner(user, project).await?;
    ensure!(
        (1..=50).contains(&report.in_scope_count()),
        "Analysis requires 1–50 in-scope OWASP findings"
    );
    let fingerprint = fingerprint(report, settings)?;
    let cached = if regenerate {
        None
    } else {
        store
            .cached_analysis(user, project, id, &fingerprint)
            .await?
    };
    let analysis = match cached {
        Some(analysis) => analysis,
        None => llm::analyze(settings, key, report).await?,
    };
    store
        .save_analysis(user, project, id, &fingerprint, &analysis)
        .await?;
    Ok(analysis)
}

pub(super) fn check_model(settings: &Settings, models: &[String]) -> Result<()> {
    let model = settings
        .model
        .strip_prefix("models/")
        .unwrap_or(&settings.model);
    ensure!(
        models
            .iter()
            .any(|id| id.strip_prefix("models/").unwrap_or(id) == model),
        "Connected, but the selected model was not listed. Check its availability or enter a model manually."
    );
    Ok(())
}

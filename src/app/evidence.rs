mod capture;
mod checks;

pub(super) use capture::{Captures, api, preview as capture_preview, save as save_capture};
mod har;

pub(super) use har::{MAX_REQUEST, import};

use super::{Answer, Error, Fields, Shared, denied, field, mutation, projects::owner, session};
use crate::{
    domain::Outcome,
    model::{HeaderReview, Policy},
    scope::{HttpEvidence, parse_resource},
    ui, web,
};
use axum::{
    Form,
    extract::{Path, Query, State, rejection::FormRejection},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
};
use checks::{CACHE, CONTENT_TYPE, COOKIE, CSP, REFERRER, REPORT_ONLY, XFO};
use std::collections::BTreeMap;

const MAX_HEADERS: usize = 16 * 1024;
const HSTS: &str = "strict-transport-security";
const NOSNIFF: &str = "x-content-type-options";

pub(super) async fn page(
    State(app): State<Shared>,
    Path(id): Path<String>,
    Query(query): Query<Fields>,
    headers: HeaderMap,
) -> Answer<Html<String>> {
    let session = session(&app, &headers)?;
    let project = owner(&app, &session, &id).await?;
    let html = match field(&query, "mode") {
        "har" => ui::har::form(&project, &session, "", None, false)?,
        "paste" => ui::imported_evidence(&project, &session, None, "", None)?,
        _ => ui::har::capture(&project, &session)?,
    };
    Ok(Html(html))
}

pub(super) async fn analyze(
    State(app): State<Shared>,
    Path(id): Path<String>,
    headers: HeaderMap,
    form: Result<Form<Fields>, FormRejection>,
) -> Answer<Response> {
    let Form(form) = form.map_err(|error| Error(error.status(), "Invalid response header form"))?;
    let session = mutation(&app, &headers, &form)?;
    let project = owner(&app, &session, &id).await?;
    match assess(&project.base, &form) {
        Ok(report) => {
            let review = app
                .store
                .save_header_review(&session.user, &id, &report, &[], None)
                .await?;
            Ok(Redirect::to(&format!("/p/{id}/evidence/{review}")).into_response())
        }
        Err(error) => Ok((
            StatusCode::BAD_REQUEST,
            Html(ui::imported_evidence(
                &project,
                &session,
                None,
                error,
                Some(&retained_fields(&form)),
            )?),
        )
            .into_response()),
    }
}

pub(super) async fn report(
    State(app): State<Shared>,
    Path((id, review)): Path<(String, i64)>,
    Query(query): Query<Fields>,
    headers: HeaderMap,
) -> Answer<Html<String>> {
    let session = session(&app, &headers)?;
    let project = owner(&app, &session, &id).await?;
    let report = app
        .store
        .header_review(&session.user, &id, review)
        .await
        .map_err(|_| denied())?;
    if let Some(summary) = &report.har {
        let page = field(&query, "page").parse().unwrap_or(1);
        return har::report_page(&app, &project, &session, review, &report, summary, page).await;
    }
    Ok(Html(ui::imported_evidence(
        &project,
        &session,
        Some(report),
        "",
        None,
    )?))
}

fn response_status(value: &str) -> Option<u16> {
    value
        .parse::<u16>()
        .ok()
        .filter(|status| (100..=599).contains(status))
}

fn retained_fields(form: &Fields) -> Fields {
    let mut retained = Fields::new();
    if let Some(status) = response_status(field(form, "status")) {
        retained.insert("status".into(), status.to_string());
    }
    for (key, allowed) in [
        ("download", &["on"][..]),
        ("complete", &["on"][..]),
        ("sensitivity", &["yes", "no"][..]),
    ] {
        let value = field(form, key);
        if allowed.contains(&value) {
            retained.insert(key.into(), value.into());
        }
    }
    // Cookie names are safe to re-display only when they do not contain values.
    let names = field(form, "session_cookies");
    if names.len() <= 1024 && names.split_ascii_whitespace().all(checks::token) {
        retained.insert("session_cookies".into(), names.into());
    }
    retained
}

fn assess(project_url: &str, form: &Fields) -> Result<HeaderReview, &'static str> {
    let url = parse_resource(project_url).map_err(|_| "This project’s stored URL is invalid")?;
    let status =
        response_status(field(form, "status")).ok_or("Enter an HTTP status from 100 to 599")?;
    let raw = form.get("headers").map_or("", String::as_str);
    if raw.len() > MAX_HEADERS {
        return Err("Response headers must fit within 16 KiB");
    }
    let session_names = field(form, "session_cookies");
    if session_names.len() > 1024 {
        return Err("Session cookie names must fit within 1024 bytes");
    }
    let pairs = raw
        .trim_matches(['\r', '\n'])
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            if line.trim().is_empty() || (index == 0 && line.starts_with("HTTP/")) {
                return None;
            }
            Some(if line.starts_with([' ', '\t']) {
                Err("Use one response header per line without continuations")
            } else {
                line.split_once(':')
                    .ok_or("Use one response header per line in Name: value format")
            })
        });
    evaluate(&url, status, pairs, form, false)
}

fn evaluate<'a>(
    url: &url::Url,
    status: u16,
    pairs: impl Iterator<Item = Result<(&'a str, &'a str), &'static str>>,
    form: &Fields,
    recorded: bool,
) -> Result<HeaderReview, &'static str> {
    let session_names = field(form, "session_cookies");
    let mut headers = checks::Headers::new();
    let mut cookies = Vec::new();
    for pair in pairs {
        let (name, value) = pair?;
        let Some(name) = [
            HSTS,
            NOSNIFF,
            CONTENT_TYPE,
            CSP,
            REPORT_ONLY,
            XFO,
            COOKIE,
            REFERRER,
            CACHE,
        ]
        .into_iter()
        .find(|header| name.trim().eq_ignore_ascii_case(header)) else {
            continue;
        };
        let value = value.trim();
        let legacy = matches!(name, HSTS | NOSNIFF);
        if (legacy && value.len() > 1024)
            || value
                .bytes()
                .any(|byte| byte.is_ascii_control() && (legacy || byte != b'\t'))
        {
            return Err("A supported response header has an invalid value");
        }
        if name == COOKIE {
            cookies.push(checks::cookie(
                value,
                session_names,
                url.scheme() == "https",
            ));
        } else {
            headers.entry(name).or_default().push(value);
        }
    }
    let mut legacy_headers = BTreeMap::new();
    for name in [NOSNIFF, HSTS] {
        if let Some(values) = headers.get(name) {
            match values.as_slice() {
                [value] => {
                    legacy_headers.insert(name.to_owned(), (*value).to_owned());
                }
                _ if recorded => {}
                _ => return Err("Enter at most one line for each supported response header"),
            }
        }
    }
    let response = HttpEvidence {
        final_url: url.to_string(),
        status,
        headers: legacy_headers,
        body: String::new(),
    };
    let policy = Policy {
        download: field(form, "download") == "on",
        hsts_min: Some(1),
        expected_form: None,
        sri: false,
    };
    let complete = field(form, "complete") == "on";
    let observations = web::evaluate(Ok(&response), &policy)
        .into_iter()
        .filter_map(|mut observation| {
            let header = match observation.rule.as_str() {
                "A02-01" => NOSNIFF,
                "A02-02" => HSTS,
                _ => return None,
            };
            if recorded
                && observation.outcome != Outcome::Na
                && headers.get(header).is_some_and(|values| values.len() > 1)
            {
                observation.outcome = Outcome::Insufficient;
                observation.observed =
                    "Repeated response header values make this check ambiguous".into();
            } else if observation.outcome == Outcome::Finding
                && !complete
                && !response.headers.contains_key(header)
            {
                observation.outcome = Outcome::Insufficient;
                observation.observed =
                    "This header was omitted from an incomplete submission".into();
            }
            Some(observation)
        })
        .chain(checks::assess(
            &headers,
            &cookies,
            status,
            complete,
            field(form, "sensitivity"),
        ))
        .collect();
    Ok(HeaderReview {
        target: web::redacted_location(url),
        status,
        assessed_at: crate::auth::now(),
        observations,
        har: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{Observation, catalog, extensions, imported_header_rules};

    const TARGET: &str = "https://example.invalid/private";

    fn form(headers: &str) -> Fields {
        Fields::from([
            ("status".into(), "200".into()),
            ("headers".into(), headers.into()),
        ])
    }

    fn result<'a>(report: &'a HeaderReview, id: &str) -> &'a Observation {
        report
            .observations
            .iter()
            .find(|item| item.rule == id)
            .unwrap()
    }

    #[test]
    fn assesses_only_supported_headers_and_treats_omissions_conservatively() {
        let mut form = form("x-CoNtEnT-tYpE-oPtIoNs: NoSnIfF");
        form.insert("download".into(), "on".into());
        let report = assess(TARGET, &form).unwrap();
        let rules = imported_header_rules();
        assert_eq!(rules.len(), 7);
        assert_eq!(report.observations.len(), rules.len());
        for rule in &rules {
            assert_eq!(
                report
                    .observations
                    .iter()
                    .filter(|o| o.rule == rule.id)
                    .count(),
                1
            );
        }
        for rule in rules.iter().filter(|rule| rule.method == "X") {
            assert!(
                !catalog()
                    .iter()
                    .chain(&extensions())
                    .any(|other| other.id == rule.id)
            );
        }
        for observation in &report.observations {
            let expected = if observation.rule == "A02-01" {
                Outcome::Passed
            } else {
                Outcome::Insufficient
            };
            assert_eq!(observation.outcome, expected, "{}", observation.rule);
        }
        assert!(!report.target.contains("private") && !report.target.contains("secret"));
        form.insert("complete".into(), "on".into());
        assert_eq!(
            result(&assess(TARGET, &form).unwrap(), "A02-02").outcome,
            Outcome::Finding
        );
        form.insert("status".into(), "403".into());
        let report = assess(TARGET, &form).unwrap();
        assert_eq!(result(&report, "A02-01").outcome, Outcome::Insufficient);
        assert_eq!(result(&report, "A02-02").outcome, Outcome::Insufficient);
    }

    #[test]
    fn script_policy_accounts_for_enforcement_fallback_and_multiple_policies() {
        for (headers, expected, message) in [
            (
                "Content-Security-Policy-Report-Only: script-src 'self'",
                Outcome::Finding,
                "Report-only",
            ),
            (
                "Content-Security-Policy: default-src https:",
                Outcome::Finding,
                "default-src",
            ),
            (
                "Content-Security-Policy: script-src https://*",
                Outcome::Finding,
                "script-src",
            ),
            (
                "Content-Security-Policy: default-src *; script-src 'self'",
                Outcome::Passed,
                "restricts",
            ),
            (
                "Content-Security-Policy: script-src *; script-src-elem 'self'",
                Outcome::Passed,
                "restricts",
            ),
            (
                "Content-Security-Policy: script-src *\nCONTENT-SECURITY-POLICY: default-src 'none'",
                Outcome::Passed,
                "restricts",
            ),
            (
                "Content-Security-Policy: script-src *, script-src 'self'",
                Outcome::Passed,
                "restricts",
            ),
            (
                "Content-Security-Policy: script-src https: 'nonce-abc' 'strict-dynamic'",
                Outcome::Insufficient,
                "ambiguous",
            ),
        ] {
            let mut form = form(&format!(
                "cOnTeNt-TyPe: TEXT/HTML; charset=utf-8\n{headers}"
            ));
            form.insert("complete".into(), "on".into());
            let report = assess(TARGET, &form).unwrap();
            let observed = result(&report, "X02-01");
            assert_eq!(observed.outcome, expected, "{headers}");
            assert!(observed.observed.contains(message), "{}", observed.observed);
        }
    }

    #[test]
    fn framing_applies_enforced_precedence_independently() {
        for (headers, expected, message) in [
            (
                "Content-Security-Policy: script-src 'none'; frame-ancestors *\nX-Frame-Options: DENY",
                Outcome::Finding,
                "takes precedence",
            ),
            (
                "Content-Security-Policy: script-src *; frame-ancestors 'none'\nX-Frame-Options: invalid",
                Outcome::Passed,
                "takes precedence",
            ),
            (
                "Content-Security-Policy-Report-Only: frame-ancestors *\nx-FRaME-Options: sAmeOrigin",
                Outcome::Passed,
                "SAMEORIGIN",
            ),
            (
                "Content-Security-Policy: default-src 'none'\nX-Frame-Options: ALLOW-FROM https://example.invalid",
                Outcome::Finding,
                "unsupported",
            ),
            (
                "Content-Security-Policy: default-src 'none'",
                Outcome::Finding,
                "Neither",
            ),
            (
                "Content-Security-Policy: frame-ancestors 'invalid'",
                Outcome::Finding,
                "invalid",
            ),
        ] {
            let mut form = form(&format!("Content-Type: text/html\n{headers}"));
            form.insert("complete".into(), "on".into());
            let report = assess(TARGET, &form).unwrap();
            let observed = result(&report, "A02-05");
            assert_eq!(observed.outcome, expected, "{headers}");
            assert!(observed.observed.contains(message), "{}", observed.observed);
        }
        let report = assess(TARGET, &form("Content-Type: application/json")).unwrap();
        assert_eq!(result(&report, "A02-05").outcome, Outcome::Na);
        assert_eq!(result(&report, "X02-01").outcome, Outcome::Na);
    }

    #[test]
    fn only_cookie_attributes_survive_parsing() {
        let mut form = form(
            "sEt-CoOkIe: SID=FIRST_SECRET; Expires=Wed, 21 Oct 2030 07:28:00 GMT; Secure; HTTPOnly; SameSite=Lax\r\nSET-COOKIE: prefs=SECOND_SECRET\r\nSet-Cookie: tracking=THIRD_SECRET; SameSite=None\r\nSet-Cookie: malformed FOURTH_SECRET",
        );
        form.insert("session_cookies".into(), "SID".into());
        let report = assess(TARGET, &form).unwrap();
        let cookie = result(&report, "X07-01");
        assert_eq!(cookie.outcome, Outcome::Finding);
        let lines: Vec<_> = cookie.observed.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].contains("has Secure, HttpOnly"));
        assert!(lines[1].contains("No session cookie name matched"));
        assert!(lines[2].contains("SameSite=None requires Secure"));
        assert!(lines[3].contains("Insufficient evidence"));
        assert!(!format!("{:?}", report.observations).contains("_SECRET"));
        assert!(!cookie.observed.contains("SID") && !cookie.observed.contains("prefs"));
        assert!(
            result(&assess("http://example.invalid", &form).unwrap(), "X07-01")
                .observed
                .contains("over HTTP")
        );
    }

    #[test]
    fn referrer_uses_the_last_recognized_token_and_cache_requires_context() {
        let report = assess(
            TARGET,
            &form("rEfErReR-PoLiCy: unsafe-url, unknown\nCACHE-CONTROL: public"),
        )
        .unwrap();
        assert_eq!(result(&report, "X02-02").outcome, Outcome::Finding);
        assert_eq!(result(&report, "A02-06").outcome, Outcome::Insufficient);
        for (headers, outcome, message) in [
            ("Cache-Control: Public", Outcome::Finding, "public"),
            ("Cache-Control: s-maxage=0", Outcome::Finding, "s-maxage"),
            (
                "Cache-Control: private, must-revalidate",
                Outcome::Passed,
                "Private caches may still store",
            ),
            (
                "Cache-Control: private=\"Set-Cookie, X-Token\"",
                Outcome::Insufficient,
                "whole-response",
            ),
            (
                "Cache-Control: private\nCache-Control: public",
                Outcome::Insufficient,
                "both private",
            ),
            (
                "Cache-Control: custom=\"public, no-store\", max-age=60",
                Outcome::Insufficient,
                "whole-response",
            ),
            (
                "Cache-Control: no-store",
                Outcome::Passed,
                "both shared and private",
            ),
        ] {
            let mut form = form(&format!(
                "Referrer-Policy: unsafe-url\nREFERRER-POLICY: strict-origin, future\n{headers}"
            ));
            form.insert("sensitivity".into(), "yes".into());
            let report = assess(TARGET, &form).unwrap();
            assert_eq!(result(&report, "X02-02").outcome, Outcome::Passed);
            assert_eq!(result(&report, "A02-06").outcome, outcome, "{headers}");
            assert!(result(&report, "A02-06").observed.contains(message));
        }
    }
}

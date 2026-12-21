use crate::{auth, evidence};
use anyhow::{Context, Result, bail, ensure};
use reqwest::{
    Client, Response, Url,
    header::{HeaderMap, SET_COOKIE, STRICT_TRANSPORT_SECURITY},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    error::Error,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use url::Host;

const MIN_HSTS_AGE: u64 = 31_536_000;
const UNKNOWN: &str = "insufficient_evidence";

fn parse_target(input: &str) -> Result<Url> {
    let mut url =
        Url::parse(input).map_err(|_| anyhow::anyhow!("Expected an absolute HTTPS URL"))?;
    ensure!(
        url.scheme() == "https" && url.has_host(),
        "Expected an absolute HTTPS URL"
    );
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "URL credentials are unsupported"
    );
    url.set_fragment(None);
    Ok(url)
}

async fn client(url: &Url) -> Result<(Client, bool)> {
    let mut builder = Client::builder()
        .use_rustls_tls()
        .tls_info(true)
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(Duration::from_secs(15));
    let loopback = match url.host() {
        Some(Host::Domain("localhost")) => true,
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        _ => false,
    };
    let fixture_ca = loopback
        .then(|| std::env::var_os("RUSTSCOPE_TEST_CA_PEM"))
        .flatten();
    let fixture = fixture_ca.is_some();
    if let Some(path) = fixture_ca {
        if url.host_str() == Some("localhost") {
            builder = builder.resolve_to_addrs(
                "localhost",
                &[
                    (std::net::Ipv4Addr::LOCALHOST, 0).into(),
                    (std::net::Ipv6Addr::LOCALHOST, 0).into(),
                ],
            );
        }
        let pem = tokio::fs::read(path)
            .await
            .map_err(|_| anyhow::anyhow!("Could not read the loopback fixture CA"))?;
        let certificates = reqwest::Certificate::from_pem_bundle(&pem)
            .map_err(|_| anyhow::anyhow!("Invalid loopback fixture CA"))?;
        ensure!(
            !certificates.is_empty(),
            "Missing loopback fixture CA certificate"
        );
        builder = builder.tls_built_in_root_certs(false);
        for certificate in certificates {
            builder = builder.add_root_certificate(certificate);
        }
    }
    Ok((
        builder
            .build()
            .map_err(|_| anyhow::anyhow!("Could not configure the HTTPS client"))?,
        fixture,
    ))
}

fn certificate_rejected(error: &reqwest::Error) -> bool {
    if !error.is_connect() {
        return false;
    }
    // Reqwest does not expose the Rustls error type. Match only the certificate
    // validation diagnostic inside the connection error's source chain.
    let mut source = error.source();
    while let Some(cause) = source {
        if cause.to_string().starts_with("invalid peer certificate:") {
            return true;
        }
        source = cause.source();
    }
    false
}

pub(super) async fn collect(input: &str) -> Result<Value> {
    let mut url = parse_target(input)?;
    let (client, fixture) = client(&url).await?;
    let started = std::time::Instant::now();
    let response = match client.get(url.clone()).send().await {
        Ok(response) => Some(response),
        Err(error) if certificate_rejected(&error) => None,
        Err(error) if error.is_timeout() => bail!("HTTPS request timed out"),
        Err(_) => bail!("HTTPS request failed before response headers arrived"),
    };
    if fixture {
        // Fixture releases bind ephemeral ports. Compare their endpoint captures
        // independently of the port chosen for each local server run.
        url.set_port(None).expect("validated HTTPS URL");
    }
    let elapsed = started.elapsed().as_millis() as u64;
    let mut report = result(&url, fixture, response.as_ref())?;
    report["source"]["elapsed_ms"] = json!(elapsed);
    Ok(report)
}

fn fixture_build(headers: &HeaderMap) -> Option<&'static str> {
    let mut values = headers.get_all("x-rustscope-demo-build").iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    match first.as_bytes() {
        b"41" => Some("41"),
        b"42" => Some("42"),
        _ => None,
    }
}

fn hsts_observation(headers: &HeaderMap) -> Value {
    let values: Vec<_> = headers
        .get_all(STRICT_TRANSPORT_SECURITY)
        .iter()
        .map(|value| value.to_str().unwrap_or(""))
        .collect();
    let mut observed = json!({});
    if !values.is_empty() {
        observed["strict-transport-security"] = json!(values);
    }
    observed
}

fn header_presence(headers: &HeaderMap) -> Value {
    [
        "content-security-policy",
        "permissions-policy",
        "referrer-policy",
        "x-content-type-options",
        "x-frame-options",
    ]
    .into_iter()
    .map(|name| (name.to_owned(), json!(headers.contains_key(name))))
    .collect::<serde_json::Map<_, _>>()
    .into()
}

fn cookie_summary(headers: &HeaderMap) -> (&'static str, &'static str, Value) {
    let (mut total, mut secure, mut http_only, mut same_site, mut unreadable) = (0, 0, 0, 0, 0);
    for value in headers.get_all(SET_COOKIE) {
        total += 1;
        let Ok(value) = value.to_str() else {
            unreadable += 1;
            continue;
        };
        let mut fields = value.split(';');
        let valid_pair = fields
            .next()
            .and_then(|pair| pair.split_once('='))
            .is_some_and(|(name, _)| {
                reqwest::header::HeaderName::from_bytes(name.trim().as_bytes()).is_ok()
            });
        if !valid_pair {
            unreadable += 1;
            continue;
        }
        let (mut has_secure, mut has_http_only, mut has_same_site) = (false, false, false);
        for attribute in fields {
            let (name, value) = attribute.split_once('=').unwrap_or((attribute, ""));
            let name = name.trim();
            has_secure |= name.eq_ignore_ascii_case("Secure");
            has_http_only |= name.eq_ignore_ascii_case("HttpOnly");
            has_same_site |= name.eq_ignore_ascii_case("SameSite")
                && ["Strict", "Lax", "None"]
                    .iter()
                    .any(|mode| value.trim().eq_ignore_ascii_case(mode));
        }
        secure += usize::from(has_secure);
        http_only += usize::from(has_http_only);
        same_site += usize::from(has_same_site);
    }
    let (verdict, reason) = if total == 0 {
        (UNKNOWN, "no_set_cookie_in_response")
    } else if secure < total - unreadable {
        ("fail", "visible_cookie_missing_secure")
    } else if unreadable > 0 {
        (UNKNOWN, "unreadable_set_cookie")
    } else {
        ("pass", "visible_cookies_have_secure")
    };
    (
        verdict,
        reason,
        json!({
            "set_cookie_count": total,
            "secure_count": secure,
            "http_only_count": http_only,
            "explicit_same_site_count": same_site,
            "unreadable_count": unreadable,
        }),
    )
}

fn result(url: &Url, fixture: bool, response: Option<&Response>) -> Result<Value> {
    let project = url.origin().ascii_serialization();
    let trust = if fixture {
        "loopback_fixture_ca"
    } else {
        "public_roots"
    };
    let resource = format!(
        "endpoint-{}",
        hex::encode(Sha256::digest(format!("{trust}:{}", url.as_str())))
    );
    let capture = auth::token();
    let reference = format!("https-get/{capture}");
    let captured_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("System time is before the Unix epoch")?
        .as_millis() as i64;
    let headers = response.map(Response::headers);
    let observations: Vec<_> = headers
        .into_iter()
        .map(|headers| {
            json!({
                "rule_id":"A02-02", "resource":resource, "ref":reference, "build_id":capture,
                "revision":capture, "captured_at":captured_at, "complete":true,
                "data":{"scheme":"https","headers":hsts_observation(headers)}
            })
        })
        .collect();
    let mut report = evidence::check(
        &json!({
            "schema_version":1, "project":project, "environment":"url", "build_id":capture,
            "revision":capture, "controls":[{
                "rule_id":"A02-02", "resource":resource, "expected":{"min_max_age_seconds":MIN_HSTS_AGE},
            }], "observations":observations,
        }),
        false,
    )?;
    let fingerprint = response
        .and_then(|response| response.extensions().get::<reqwest::tls::TlsInfo>())
        .and_then(|tls| tls.peer_certificate())
        .map(|der| hex::encode(Sha256::digest(der)));
    report["source"] = json!({
        "method":"GET", "http_version":response.map(|r|format!("{:?}",r.version())),
        "leaf_sha256":fingerprint,
        "kind":"https_url", "status_code":response.map(|response| response.status().as_u16()),
        "trust":trust, "captured_at":captured_at, "endpoint":resource,
        "demo_build":headers.filter(|_| fixture).and_then(fixture_build),
    });
    let Value::Array(mut checks) = report["checks"].take() else {
        bail!("Missing HTTPS check result");
    };
    if let Some(headers) = headers {
        checks[0]["observed"]["header_presence"] = header_presence(headers);
    } else {
        checks[0]["reason"] = json!("no_https_response");
    }

    let check = |rule: &str,
                 verdict: &str,
                 reason: &str,
                 severity: &str,
                 expected: Value,
                 observed: Value,
                 artifact: &str,
                 fix: &str,
                 verify: &str,
                 has_evidence: bool| {
        json!({
            "id":format!("{rule}/{resource}"), "rule_id":rule, "resource":resource,
            "category":format!("{}:2025", &rule[..3]), "rule_version":"1",
            "verdict":verdict, "reason":reason, "severity":severity, "expected":expected, "observed":observed,
            "evidence_refs":has_evidence.then_some(reference.as_str()).as_slice(),
            "observation_ref":has_evidence.then_some(&reference),
            "captured_at":has_evidence.then_some(captured_at), "artifact":artifact, "fix":fix, "verify":verify,
            "setting_id":null, "setting_revision":null, "location":null, "job":null,
        })
    };
    let gap = |rule, reason, severity, artifact, verify| {
        check(
            rule,
            UNKNOWN,
            reason,
            severity,
            json!({}),
            Value::Null,
            artifact,
            "",
            verify,
            false,
        )
    };
    checks.push(gap("A01-01", "missing_route_role_policy_and_ci_assertion", "high", "authorization-ci",
        "Export the route and role policy, effective authorization settings, and the corresponding CI assertions."));
    let certificate_valid = response.is_some();
    checks.push(check(
        "A04-URL",
        if certificate_valid { "pass" } else { "fail" },
        if certificate_valid {
            "observed_https_certificate_validated"
        } else {
            "https_certificate_rejected"
        },
        "high",
        json!({"certificate_valid":true,"trust":trust}),
        json!({"certificate_valid":certificate_valid}),
        "https-certificate",
        "Review the deployed certificate chain and endpoint identity.",
        "Capture another HTTPS response with standard certificate and hostname validation.",
        true,
    ));
    checks.push(gap(
        "A05-01",
        "missing_query_metadata_and_parameter_binding_assertion",
        "high",
        "query-ci",
        "Export the application query metadata and CI assertion for parameter binding.",
    ));
    let (verdict, reason, observed) =
        headers
            .map(cookie_summary)
            .unwrap_or((UNKNOWN, "no_https_response", Value::Null));
    checks.push(check(
        "A07-URL", verdict, reason, "medium", json!({"visible_set_cookie_secure":true}), observed,
        "https-cookie-flags", "Review cookies set by this endpoint and apply Secure where required.",
        "Capture fresh HTTPS response cookie flags and export redacted session middleware evidence for policy coverage.",
        headers.is_some(),
    ));
    checks.push(gap("A09-01", "missing_signin_correlation_and_complete_audit_window", "medium", "signin-audit",
        "Export a completed CI sign-in correlation and the complete audit window with the expected outcome."));

    checks.sort_by(|left, right| left["id"].as_str().cmp(&right["id"].as_str()));
    let mut coverage = json!({"total":{"pass":0,"fail":0,UNKNOWN:0},"rules":{},"categories":{}});
    for check in &checks {
        let verdict = check["verdict"].as_str().expect("check verdict");
        let rule = check["rule_id"].as_str().expect("rule ID");
        let category = check["category"].as_str().expect("category ID");
        let mut counts = json!({"pass":0,"fail":0,UNKNOWN:0});
        counts[verdict] = json!(1);
        coverage["total"][verdict] = json!(coverage["total"][verdict].as_u64().unwrap_or(0) + 1);
        coverage["rules"][rule] = counts.clone();
        coverage["categories"][category] = counts;
    }
    report["checks"] = Value::Array(checks);
    report["coverage"] = coverage;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_report_contains_flags_without_cookie_names_or_values() {
        let mut headers = HeaderMap::new();
        assert_eq!(cookie_summary(&headers).0, UNKNOWN);
        headers.append(
            SET_COOKIE,
            "one=secret; HttpOnly; SameSite=Lax".parse().unwrap(),
        );
        headers.append(
            SET_COOKIE,
            "two=private; secure; Path=/user".parse().unwrap(),
        );
        let (verdict, _, observed) = cookie_summary(&headers);
        assert_eq!(verdict, "fail");
        assert_eq!(
            observed,
            json!({"set_cookie_count":2, "secure_count":1, "http_only_count":1,
            "explicit_same_site_count":1, "unreadable_count":0})
        );
    }

    #[test]
    fn result_does_not_expose_target_path_and_query() {
        let url = parse_target("https://example.test/secret-path?key=secret-query#anchor").unwrap();
        let report = result(&url, false, None).unwrap();
        assert_eq!(report["project"], "https://example.test");
        assert_eq!(report["coverage"]["total"]["fail"], 1);
        assert_eq!(report["coverage"]["total"][UNKNOWN], 5);
        assert!(evidence::next(&report).is_ok());
        assert!(evidence::diff(&report, &report).is_ok());
        assert!(!report.to_string().contains("secret"));
        assert!(parse_target("https://user:secret@example.test").is_err());
        assert!(parse_target("http://example.test").is_err());
    }
}

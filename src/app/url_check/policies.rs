use reqwest::header::{HeaderMap, HeaderName, SET_COOKIE};
use serde_json::{Value, json};
use std::collections::BTreeSet;

fn entry(state: &str, reason: &str, facts: Value) -> Value {
    json!({"state": state, "reason": reason, "facts": facts})
}

fn absent() -> Value {
    entry("absent", "no_header_field", json!({}))
}

fn malformed() -> Value {
    entry("malformed", "unrecognized_field_syntax", json!({}))
}

fn conflicting() -> Value {
    entry(
        "conflicting",
        "multiple_field_or_directive_values",
        json!({}),
    )
}

fn observed(facts: Value) -> Value {
    entry("observed", "response_field_observed", facts)
}

fn token(value: &str) -> bool {
    HeaderName::from_bytes(value.as_bytes()).is_ok()
}

fn text_fields<'a>(headers: &'a HeaderMap, name: &str) -> Option<Vec<&'a str>> {
    headers
        .get_all(name)
        .iter()
        .map(|value| value.to_str().ok())
        .collect()
}

fn directive(part: &str) -> Option<(&str, Option<&str>)> {
    let part = part.trim();
    let (name, value) = match part.split_once('=') {
        Some((name, value)) if !value.trim().is_empty() => (name.trim(), Some(value.trim())),
        Some(_) => return None,
        None => (part, None),
    };
    token(name).then_some((name, value))
}

fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or(value)
}

fn seconds(value: Option<&str>) -> Option<u64> {
    let value = unquote(value?);
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| value.parse().ok())
        .flatten()
}

fn hsts(headers: &HeaderMap) -> Value {
    let Some(values) = text_fields(headers, "strict-transport-security") else {
        return malformed();
    };
    let value = match values.as_slice() {
        [] => return absent(),
        [value] if !value.contains(',') => value,
        [_] => return malformed(),
        _ => return conflicting(),
    };
    let (mut max_age, mut include_subdomains, mut preload) = (None, false, false);
    let mut seen = BTreeSet::new();
    for part in value.split(';').filter(|part| !part.trim().is_empty()) {
        let Some((name, value)) = directive(part) else {
            return malformed();
        };
        let name = name.to_ascii_lowercase();
        if !seen.insert(name.clone()) {
            return conflicting();
        }
        match name.as_str() {
            "max-age" => max_age = seconds(value),
            "includesubdomains" if value.is_none() => include_subdomains = true,
            "preload" if value.is_none() => preload = true,
            "includesubdomains" | "preload" => return malformed(),
            _ if value.is_none_or(|value| token(value) || unquote(value) != value) => {}
            _ => return malformed(),
        }
    }
    match max_age {
        Some(age) => observed(json!({
            "max_age_seconds": age, "include_subdomains": include_subdomains, "preload": preload,
        })),
        None => malformed(),
    }
}

#[derive(Default)]
struct Csp {
    count: usize,
    directives: BTreeSet<&'static str>,
    malformed: bool,
    duplicate_directives: bool,
}

fn csp(headers: &HeaderMap, name: &str) -> Csp {
    const KNOWN: &[&str] = &[
        "base-uri",
        "connect-src",
        "default-src",
        "font-src",
        "form-action",
        "frame-ancestors",
        "frame-src",
        "img-src",
        "media-src",
        "object-src",
        "report-to",
        "report-uri",
        "sandbox",
        "script-src",
        "script-src-attr",
        "script-src-elem",
        "style-src",
        "style-src-attr",
        "style-src-elem",
        "upgrade-insecure-requests",
        "worker-src",
    ];
    let mut summary = Csp::default();
    for field in headers.get_all(name) {
        let Ok(field) = field.to_str() else {
            summary.malformed = true;
            continue;
        };
        for policy in field.split(',') {
            let mut seen = BTreeSet::new();
            for directive in policy.split(';').filter(|part| !part.trim().is_empty()) {
                let name = directive.split_ascii_whitespace().next().unwrap_or("");
                if !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                {
                    summary.malformed = true;
                    continue;
                }
                let name = name.to_ascii_lowercase();
                if !seen.insert(name.clone()) {
                    summary.duplicate_directives = true;
                }
                if let Some(known) = KNOWN.iter().find(|known| **known == name) {
                    summary.directives.insert(known);
                }
            }
            summary.count += usize::from(!seen.is_empty());
            summary.malformed |= seen.is_empty();
        }
    }
    summary
}

fn csp_policy(enforced: &Csp, report_only: &Csp) -> Value {
    let facts = json!({
        "enforced_count": enforced.count,
        "report_only_count": report_only.count,
        "enforced_directives": enforced.directives,
        "report_only_directives": report_only.directives,
    });
    if enforced.malformed || report_only.malformed {
        entry("malformed", "unrecognized_policy_syntax", facts)
    } else if enforced.duplicate_directives || report_only.duplicate_directives {
        entry("conflicting", "duplicate_directive_in_policy", facts)
    } else if enforced.count > 0 {
        entry("enforced", "enforcement_header_present", facts)
    } else if report_only.count > 0 {
        entry("report_only", "report_only_header_present", facts)
    } else {
        entry("absent", "no_header_field", facts)
    }
}

fn singleton(
    headers: &HeaderMap,
    name: &str,
    allowed: &[&'static str],
) -> Result<Option<&'static str>, Value> {
    let values = text_fields(headers, name).ok_or_else(malformed)?;
    match values.as_slice() {
        [] => Ok(None),
        [value] => allowed
            .iter()
            .copied()
            .find(|allowed| value.trim().eq_ignore_ascii_case(allowed))
            .map(Some)
            .ok_or_else(malformed),
        _ => Err(conflicting()),
    }
}

fn framing(headers: &HeaderMap, enforced: &Csp, report_only: &Csp) -> Value {
    let frame_ancestors = enforced.directives.contains("frame-ancestors");
    let report_only_frame_ancestors = report_only.directives.contains("frame-ancestors");
    let (state, reason, x_frame_options) =
        match singleton(headers, "x-frame-options", &["deny", "sameorigin"]) {
            Ok(value) if value.is_some() || frame_ancestors || report_only_frame_ancestors => {
                ("observed", "response_field_observed", value)
            }
            Ok(_) => ("absent", "no_framing_directive_observed", None),
            Err(error) if error["state"] == "conflicting" => {
                ("conflicting", "multiple_x_frame_options_fields", None)
            }
            Err(_) => ("malformed", "unrecognized_x_frame_options", None),
        };
    let facts = json!({
        "x_frame_options": x_frame_options,
        "enforced_frame_ancestors": frame_ancestors,
        "report_only_frame_ancestors": report_only_frame_ancestors,
    });
    if enforced.malformed || report_only.malformed {
        return entry("malformed", "unrecognized_csp_syntax", facts);
    }
    if enforced.duplicate_directives || report_only.duplicate_directives {
        return entry("conflicting", "duplicate_csp_directive", facts);
    }
    entry(state, reason, facts)
}

fn referrer(headers: &HeaderMap) -> Value {
    const ALLOWED: &[&str] = &[
        "no-referrer",
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "unsafe-url",
    ];
    let Some(values) = text_fields(headers, "referrer-policy") else {
        return malformed();
    };
    if values.is_empty() {
        return absent();
    }
    let policy = values
        .iter()
        .flat_map(|value| value.split(','))
        .filter_map(|value| {
            ALLOWED
                .iter()
                .find(|allowed| value.trim().eq_ignore_ascii_case(allowed))
        })
        .next_back();
    match policy {
        Some(policy) => observed(json!({"policy": policy})),
        None => malformed(),
    }
}

fn cache(headers: &HeaderMap) -> Value {
    let Some(values) = text_fields(headers, "cache-control") else {
        return malformed();
    };
    if values.is_empty() {
        return absent();
    }
    let mut facts = json!({});
    let mut seen = BTreeSet::new();
    for part in values
        .iter()
        .flat_map(|value| value.split(','))
        .filter(|part| !part.trim().is_empty())
    {
        let Some((name, value)) = directive(part) else {
            return malformed();
        };
        let name = name.to_ascii_lowercase();
        if !seen.insert(name.clone()) {
            return conflicting();
        }
        match (name.as_str(), value) {
            ("max-age" | "s-maxage", value) => {
                let Some(age) = seconds(value) else {
                    return malformed();
                };
                let key = if name == "max-age" {
                    "max_age_seconds"
                } else {
                    "shared_max_age_seconds"
                };
                facts[key] = json!(age);
            }
            (
                "no-cache" | "no-store" | "public" | "private" | "must-revalidate"
                | "proxy-revalidate" | "immutable",
                None,
            ) => {
                facts[name.replace('-', "_")] = json!(true);
            }
            ("no-cache" | "private", Some(value)) if unquote(value) != value => {
                facts[format!("{}_field_list", name.replace('-', "_"))] = json!(true);
            }
            (
                "no-cache" | "no-store" | "public" | "private" | "must-revalidate"
                | "proxy-revalidate" | "immutable",
                Some(_),
            ) => return malformed(),
            _ if value.is_none_or(|value| token(value) || unquote(value) != value) => {}
            _ => return malformed(),
        }
    }
    if seen.is_empty() {
        return malformed();
    }
    if facts["public"] == true && (facts["private"] == true || facts["private_field_list"] == true)
    {
        return entry("conflicting", "public_and_private_cache_directives", facts);
    }
    observed(facts)
}

#[derive(Default)]
struct Cookie {
    secure: bool,
    http_only: bool,
    same_site: Option<&'static str>,
}

fn cookie(field: &str) -> Option<Cookie> {
    let mut fields = field.split(';');
    let (name, value) = fields.next()?.split_once('=')?;
    let readable_value = unquote(value.trim())
        .bytes()
        .all(|byte| matches!(byte, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e));
    if !token(name.trim()) || !readable_value {
        return None;
    }
    let mut cookie = Cookie::default();
    for part in fields.filter(|part| !part.trim().is_empty()) {
        let (name, value) = part
            .trim()
            .split_once('=')
            .map_or((part.trim(), None), |(name, value)| {
                (name.trim(), Some(value.trim()))
            });
        if let Some(value) = value.filter(|value| value.contains(',')) {
            let date_separator = name.eq_ignore_ascii_case("expires")
                && value.bytes().filter(|&byte| byte == b',').count() == 1
                && !value.contains('=');
            if !date_separator {
                return None;
            }
        }
        match name.to_ascii_lowercase().as_str() {
            "secure" if value.is_none() => cookie.secure = true,
            "httponly" if value.is_none() => cookie.http_only = true,
            "samesite" => {
                let mode = ["strict", "lax", "none"]
                    .into_iter()
                    .find(|mode| value.is_some_and(|value| value.eq_ignore_ascii_case(mode)))?;
                if cookie
                    .same_site
                    .replace(mode)
                    .is_some_and(|earlier| earlier != mode)
                {
                    return None;
                }
            }
            "secure" | "httponly" => return None,
            _ if token(name) => {}
            _ => return None,
        }
    }
    Some(cookie)
}

pub(super) fn cookie_policy(headers: &HeaderMap) -> (&'static str, &'static str, Value) {
    let (
        mut total,
        mut secure,
        mut http_only,
        mut same_site,
        mut none_without_secure,
        mut unreadable,
    ) = (0, 0, 0, 0, 0, 0);
    for value in headers.get_all(SET_COOKIE) {
        total += 1;
        let Some(cookie) = value.to_str().ok().and_then(cookie) else {
            unreadable += 1;
            continue;
        };
        secure += usize::from(cookie.secure);
        http_only += usize::from(cookie.http_only);
        same_site += usize::from(cookie.same_site.is_some());
        none_without_secure += usize::from(cookie.same_site == Some("none") && !cookie.secure);
    }
    let (verdict, reason) = if total == 0 {
        (super::UNKNOWN, "no_set_cookie_in_response")
    } else if secure < total - unreadable {
        ("fail", "visible_cookie_missing_secure")
    } else if unreadable > 0 {
        (super::UNKNOWN, "unreadable_set_cookie")
    } else {
        ("pass", "visible_cookies_have_secure")
    };
    let state = if total == 0 {
        "absent"
    } else if unreadable > 0 {
        "malformed"
    } else {
        "observed"
    };
    (
        verdict,
        reason,
        entry(
            state,
            reason,
            json!({
                "set_cookie_count": total,
                "secure_count": secure,
                "http_only_count": http_only,
                "explicit_same_site_count": same_site,
                "same_site_none_without_secure_count": none_without_secure,
                "unreadable_count": unreadable,
            }),
        ),
    )
}

pub(super) fn summarize(headers: &HeaderMap, cookies: Value) -> Value {
    let enforced = csp(headers, "content-security-policy");
    let report_only = csp(headers, "content-security-policy-report-only");
    let nosniff = match singleton(headers, "x-content-type-options", &["nosniff"]) {
        Ok(Some(_)) => observed(json!({"nosniff": true})),
        Ok(None) => absent(),
        Err(value) => value,
    };
    let permissions = if headers.contains_key("permissions-policy") {
        entry("observed", "field_presence_only", json!({"present": true}))
    } else {
        entry("absent", "no_header_field", json!({"present": false}))
    };
    json!({
        "hsts": hsts(headers),
        "csp": csp_policy(&enforced, &report_only),
        "framing": framing(headers, &enforced, &report_only),
        "nosniff": nosniff,
        "permissions_policy": permissions,
        "referrer_policy": referrer(headers),
        "cache_control": cache(headers),
        "cookies": cookies,
    })
}

pub(super) fn unavailable() -> Value {
    [
        "hsts",
        "csp",
        "framing",
        "nosniff",
        "permissions_policy",
        "referrer_policy",
        "cache_control",
        "cookies",
    ]
    .into_iter()
    .map(|key| {
        (
            key.to_owned(),
            entry("unavailable", "no_https_response", json!({})),
        )
    })
    .collect::<serde_json::Map<_, _>>()
    .into()
}

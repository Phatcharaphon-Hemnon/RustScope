use crate::domain::{Observation, Outcome, Outcome::*};
use regex::Regex;
use std::{collections::BTreeMap, sync::LazyLock};

pub(super) const CSP: &str = "content-security-policy";
pub(super) const REPORT_ONLY: &str = "content-security-policy-report-only";
pub(super) const XFO: &str = "x-frame-options";
pub(super) const REFERRER: &str = "referrer-policy";
pub(super) const CACHE: &str = "cache-control";
pub(super) const CONTENT_TYPE: &str = "content-type";
pub(super) const COOKIE: &str = "set-cookie";

pub(super) type Headers<'a> = BTreeMap<&'static str, Vec<&'a str>>;
type Check = (Outcome, &'static str);

pub(super) fn assess(
    headers: &Headers<'_>,
    cookies: &[(Outcome, String)],
    status: u16,
    complete: bool,
    sensitivity: &str,
) -> [Observation; 5] {
    let fields = |name| headers.get(name).map_or(&[][..], Vec::as_slice);
    let policies: Vec<_> = fields(CSP)
        .iter()
        .flat_map(|value| value.split(','))
        .collect();
    let html = match (status, fields(CONTENT_TYPE)) {
        (100..=199 | 204 | 205 | 304, _) => {
            Some((Na, "This status does not carry an HTML document"))
        }
        (_, [value]) => match value
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "text/html" | "application/xhtml+xml" => None,
            mime if mime
                .split_once('/')
                .is_some_and(|(kind, subtype)| token(kind) && token(subtype)) =>
            {
                Some((Na, "Content-Type identifies a non-HTML response"))
            }
            _ => Some((Insufficient, "Content-Type is malformed")),
        },
        _ => Some((
            Insufficient,
            "Supply an unambiguous Content-Type to establish whether the response is HTML",
        )),
    };
    let (cookie_outcome, cookie_message) = cookie_summary(cookies, complete);
    [
        observation(
            "X02-01",
            html.unwrap_or_else(|| scripts(&policies, !fields(REPORT_ONLY).is_empty(), complete)),
        ),
        observation(
            "A02-05",
            html.unwrap_or_else(|| framing(&policies, fields(XFO), complete)),
        ),
        Observation {
            observed: cookie_message,
            ..observation("X07-01", (cookie_outcome, ""))
        },
        observation("X02-02", referrer(fields(REFERRER), complete)),
        observation("A02-06", cache(fields(CACHE), sensitivity, complete)),
    ]
}

fn observation(rule: &str, (outcome, observed): Check) -> Observation {
    Observation {
        rule: rule.into(),
        item: "response".into(),
        outcome,
        observed: observed.into(),
    }
}

fn directive<'a>(policy: &'a str, name: &str) -> Option<&'a str> {
    policy.split(';').find_map(|part| {
        let part = part.trim();
        let end = part
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(part.len());
        part[..end]
            .eq_ignore_ascii_case(name)
            .then(|| part[end..].trim())
    })
}

enum SourceList {
    Restricted,
    Broad,
    Unclear,
    Invalid,
}

// shortcut: classify common CSP sources. Use a full CSP evaluator if browser-specific policy simulation is needed.
fn sources(value: &str, scripts: bool) -> SourceList {
    static HOST: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^(?:[a-z][a-z0-9+.-]*://)?(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)*\.?(?::(?:[0-9]+|\*))?(?:/[^\s]*)?$").unwrap()
    });
    static BROAD: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^(?:[a-z][a-z0-9+.-]*:|(?:[a-z][a-z0-9+.-]*://)?\*(?::(?:[0-9]+|\*))?(?:/[^\s]*)?)$")
            .unwrap()
    });
    static SCRIPT_KEY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^'(?:nonce|sha256|sha384|sha512)-[a-z0-9+/_-]+=*'$").unwrap()
    });
    let mut broad = false;
    let mut known = false;
    let mut unknown = false;
    let mut dynamic = false;
    for source in value.split_ascii_whitespace() {
        if BROAD.is_match(source) {
            broad = true;
        } else if source.eq_ignore_ascii_case("'strict-dynamic'") && scripts {
            dynamic = true;
        } else if ["'self'", "'none'"]
            .iter()
            .any(|keyword| source.eq_ignore_ascii_case(keyword))
            || HOST.is_match(source)
            || scripts
                && (SCRIPT_KEY.is_match(source)
                    || [
                        "'unsafe-inline'",
                        "'unsafe-eval'",
                        "'wasm-unsafe-eval'",
                        "'unsafe-hashes'",
                        "'report-sample'",
                    ]
                    .iter()
                    .any(|keyword| source.eq_ignore_ascii_case(keyword)))
        {
            known = true;
        } else {
            unknown = true;
        }
    }
    match (dynamic, broad, known, unknown) {
        (true, _, _, _) => SourceList::Unclear,
        (false, true, _, _) => SourceList::Broad,
        (false, false, true, false) => SourceList::Restricted,
        (false, false, true, true) => SourceList::Unclear,
        _ => SourceList::Invalid,
    }
}

fn scripts(policies: &[&str], report_only: bool, complete: bool) -> Check {
    let mut broad = None;
    let mut unclear = false;
    for policy in policies {
        for (name, concern) in [
            (
                "script-src-elem",
                "Enforced CSP script-src-elem permits a wildcard or scheme-wide source",
            ),
            (
                "script-src",
                "Enforced CSP script-src permits a wildcard or scheme-wide source",
            ),
            (
                "default-src",
                "Enforced CSP default-src permits a wildcard or scheme-wide source through the script fallback",
            ),
        ] {
            let Some(value) = directive(policy, name) else {
                continue;
            };
            match sources(value, true) {
                SourceList::Restricted => {
                    return (
                        Passed,
                        "An enforced CSP policy restricts script element sources without a wildcard or scheme-wide allowance",
                    );
                }
                SourceList::Broad => broad = Some(concern),
                SourceList::Unclear => unclear = true,
                // An empty script source list blocks loads. Invalid source expressions
                // need separate interpretation before reporting a definitive result.
                SourceList::Invalid if value.is_empty() => {
                    return (
                        Passed,
                        "An enforced CSP directive has an empty script source list",
                    );
                }
                SourceList::Invalid => unclear = true,
            }
            break;
        }
    }
    if unclear {
        (
            Insufficient,
            "An enforced CSP script directive has unsupported or ambiguous sources",
        )
    } else if let Some(concern) = broad {
        (Finding, concern)
    } else if report_only {
        if complete {
            (
                Finding,
                "Report-only CSP does not enforce script restrictions. No enforced script directive was supplied",
            )
        } else {
            (
                Insufficient,
                "Only report-only CSP or unrelated directives were supplied. Supply the enforced script policy if present",
            )
        }
    } else if complete {
        (
            Finding,
            "No enforced script-src-elem, script-src, or default-src restriction was found",
        )
    } else {
        (
            Insufficient,
            "No enforced script source directive was supplied",
        )
    }
}

fn framing(policies: &[&str], xfo: &[&str], complete: bool) -> Check {
    let mut broad = false;
    let mut unclear = false;
    let mut invalid = false;
    for value in policies
        .iter()
        .filter_map(|policy| directive(policy, "frame-ancestors"))
    {
        match sources(value, false) {
            SourceList::Restricted => {
                return (
                    Passed,
                    "Enforced CSP frame-ancestors restricts framing and takes precedence over X-Frame-Options",
                );
            }
            SourceList::Broad => broad = true,
            SourceList::Unclear => unclear = true,
            SourceList::Invalid if value.is_empty() => {
                return (
                    Passed,
                    "Enforced CSP frame-ancestors has an empty source list, blocking framing",
                );
            }
            SourceList::Invalid => invalid = true,
        }
    }
    if unclear {
        return (
            Insufficient,
            "Enforced CSP frame-ancestors contains ambiguous sources",
        );
    }
    if broad {
        return (
            Finding,
            "Enforced CSP frame-ancestors allows a wildcard or scheme-wide source and takes precedence over X-Frame-Options",
        );
    }
    if invalid {
        return (
            Finding,
            "Enforced CSP frame-ancestors contains an invalid source list",
        );
    }
    if !complete {
        return (
            Insufficient,
            "Confirm the supported headers are complete to rule out an omitted frame-ancestors directive",
        );
    }
    let values: Vec<_> = xfo
        .iter()
        .flat_map(|field| field.split(','))
        .map(|value| value.trim().to_ascii_lowercase())
        .collect();
    match values.first().map(String::as_str) {
        None => (
            Finding,
            "Neither enforced CSP frame-ancestors nor X-Frame-Options was present",
        ),
        Some(first)
            if matches!(first, "deny" | "sameorigin")
                && values.iter().all(|value| value == first) =>
        {
            (
                Passed,
                if first == "deny" {
                    "X-Frame-Options: DENY blocks framing"
                } else {
                    "X-Frame-Options: SAMEORIGIN limits framing to the same origin"
                },
            )
        }
        _ => (
            Finding,
            "X-Frame-Options is invalid, conflicting, or unsupported. Use DENY or SAMEORIGIN",
        ),
    }
}

pub(super) fn token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^`_|~".contains(&b))
}

pub(super) fn cookie(value: &str, session_names: &str, https: bool) -> (Outcome, String) {
    let result = |outcome, message: &str| (outcome, message.to_owned());
    let mut parts = value.split(';');
    let Some((name, raw_value)) = parts.next().and_then(|pair| pair.split_once('=')) else {
        return result(
            Insufficient,
            "Set-Cookie has no recognizable name/value pair",
        );
    };
    let raw_value = raw_value.trim();
    let octets = raw_value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(raw_value);
    if !token(name.trim())
        || !octets
            .bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e))
    {
        return result(
            Insufficient,
            "Set-Cookie has a malformed or combined name/value pair",
        );
    }
    // Retain only recognized attributes and the session designation.
    let session = session_names
        .split_ascii_whitespace()
        .any(|item| item == name.trim());
    let mut secure = false;
    let mut http_only = false;
    let mut same_site = None;
    for part in parts {
        let (key, setting) = part.split_once('=').unwrap_or((part, ""));
        let key = key.trim();
        let setting = setting.trim();
        if part.contains(',')
            && !(key.eq_ignore_ascii_case("expires")
                && !setting.contains('=')
                && setting.split(',').count() == 2)
        {
            return result(
                Insufficient,
                "Set-Cookie may contain combined fields. Paste each field on its own line",
            );
        }
        if key.eq_ignore_ascii_case("secure") {
            secure = true;
        } else if key.eq_ignore_ascii_case("httponly") {
            http_only = true;
        } else if key.eq_ignore_ascii_case("samesite") {
            same_site = Some(setting);
        }
    }
    let none_without_secure =
        same_site.is_some_and(|setting| setting.eq_ignore_ascii_case("none")) && !secure;
    let mut concerns = Vec::new();
    if none_without_secure {
        concerns.push("SameSite=None requires Secure");
    }
    if session {
        if !https {
            concerns.push("designated session cookie was supplied over HTTP");
        }
        if !secure && !none_without_secure {
            concerns.push("designated session cookie lacks Secure");
        }
        if !http_only {
            concerns.push("designated session cookie lacks HttpOnly");
        }
        if !same_site.is_some_and(|setting| {
            ["none", "lax", "strict"]
                .iter()
                .any(|valid| setting.eq_ignore_ascii_case(valid))
        }) {
            concerns.push("designated session cookie lacks an explicit valid SameSite value");
        }
    }
    if !concerns.is_empty() {
        (Finding, concerns.join(". "))
    } else if session {
        result(
            Passed,
            "Designated session cookie has Secure, HttpOnly, and a recognized SameSite value",
        )
    } else {
        result(
            Passed,
            "No SameSite=None/Secure conflict. No session cookie name matched this field",
        )
    }
}

fn cookie_summary(cookies: &[(Outcome, String)], complete: bool) -> (Outcome, String) {
    if cookies.is_empty() {
        return if complete {
            (Na, "No Set-Cookie fields were present".into())
        } else {
            (Insufficient, "No Set-Cookie fields were supplied".into())
        };
    }
    let outcome = if cookies.iter().any(|entry| entry.0 == Finding) {
        Finding
    } else if cookies.iter().any(|entry| entry.0 == Insufficient) {
        Insufficient
    } else {
        Passed
    };
    let details = cookies
        .iter()
        .enumerate()
        .map(|(index, (outcome, message))| {
            format!(
                "Set-Cookie #{} · {}. {}.",
                index + 1,
                outcome.label(),
                message
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    (outcome, details)
}

fn referrer(fields: &[&str], complete: bool) -> Check {
    let effective = fields
        .iter()
        .flat_map(|value| value.split(','))
        .rev()
        .map(|value| value.trim().to_ascii_lowercase())
        .find(|policy| {
            matches!(
                policy.as_str(),
                "no-referrer"
                    | "no-referrer-when-downgrade"
                    | "same-origin"
                    | "origin"
                    | "strict-origin"
                    | "origin-when-cross-origin"
                    | "strict-origin-when-cross-origin"
                    | "unsafe-url"
            )
        });
    match effective.as_deref() {
        Some("unsafe-url") => (
            Finding,
            "Effective Referrer-Policy unsafe-url permits the full referring URL across origins",
        ),
        Some("no-referrer-when-downgrade") => (
            Finding,
            "Effective Referrer-Policy no-referrer-when-downgrade permits the full referring URL across origins on non-downgrade requests",
        ),
        Some(_) => (
            Passed,
            "The last recognized Referrer-Policy value limits cross-origin referrers to the origin or suppresses them",
        ),
        None if fields.is_empty() && complete => (
            Insufficient,
            "Referrer-Policy is absent. Browser defaults may apply",
        ),
        None if fields.is_empty() => (
            Insufficient,
            "Referrer-Policy was omitted from the submission",
        ),
        None => (
            Insufficient,
            "Referrer-Policy contains no recognized policy value",
        ),
    }
}

fn cache(fields: &[&str], sensitivity: &str, complete: bool) -> Check {
    match sensitivity {
        "yes" => {}
        "no" => {
            return (
                Na,
                "The response was designated as neither sensitive nor authenticated",
            );
        }
        _ => {
            return (
                Insufficient,
                "Specify whether the response is sensitive or authenticated",
            );
        }
    }
    if fields.is_empty() {
        return if complete {
            (
                Insufficient,
                "Cache-Control is absent. The headers do not establish storage restrictions",
            )
        } else {
            (
                Insufficient,
                "Cache-Control was omitted from the submission",
            )
        };
    }
    static DIRECTIVE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)^[ \t]*([!#$%&'*+.^_`|~0-9a-z-]+)(?:[ \t]*=[ \t]*(?:"((?:[^"\\]|\\.)*)"|([!#$%&'*+.^_`|~0-9a-z-]+)))?[ \t]*(?:,|$)"#).unwrap()
    });
    let mut no_store = false;
    let mut private = false;
    let mut shared = None;
    for mut value in fields.iter().copied() {
        while !value.trim().is_empty() {
            value = value.trim_start();
            if let Some(rest) = value.strip_prefix(',') {
                value = rest;
                continue;
            }
            let Some(parts) = DIRECTIVE.captures(value) else {
                return (Insufficient, "Cache-Control contains malformed directives");
            };
            let argument = parts
                .get(2)
                .or_else(|| parts.get(3))
                .map(|part| part.as_str());
            match (parts[1].to_ascii_lowercase().as_str(), argument) {
                ("no-store", None) => no_store = true,
                ("private", None) => private = true,
                ("public", None) => {
                    shared = Some("Cache-Control public explicitly permits shared caching")
                }
                ("s-maxage", Some(age))
                    if !age.is_empty() && age.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    shared = Some("Cache-Control s-maxage explicitly sets shared-cache freshness")
                }
                ("no-store" | "public" | "s-maxage", _) => {
                    return (
                        Insufficient,
                        "Cache-Control contains an invalid storage directive",
                    );
                }
                _ => {}
            }
            value = &value[parts.get(0).unwrap().end()..];
        }
    }
    if no_store {
        (
            Passed,
            "Cache-Control no-store prohibits storage by both shared and private caches",
        )
    } else if private && shared.is_some() {
        (
            Insufficient,
            "Cache-Control contains both private and a directive permitting shared caching",
        )
    } else if private {
        (
            Passed,
            "Cache-Control private prohibits shared caching. Private caches may still store the response. Use no-store to forbid storage",
        )
    } else if let Some(concern) = shared {
        (Finding, concern)
    } else {
        (
            Insufficient,
            "Cache-Control does not establish a whole-response storage restriction or explicitly permit shared caching",
        )
    }
}

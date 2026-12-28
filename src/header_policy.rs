use reqwest::header::HeaderName;
use std::collections::BTreeSet;

pub(crate) fn token(value: &str) -> bool {
    HeaderName::from_bytes(value.as_bytes()).is_ok()
}

pub(crate) fn directive(part: &str) -> Option<(&str, Option<&str>)> {
    let part = part.trim();
    let (name, value) = match part.split_once('=') {
        Some((name, value)) if !value.trim().is_empty() => (name.trim(), Some(value.trim())),
        Some(_) => return None,
        None => (part, None),
    };
    token(name).then_some((name, value))
}

pub(crate) fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or(value)
}

pub(crate) fn seconds(value: Option<&str>) -> Option<u64> {
    let value = unquote(value?);
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| value.parse().ok())
        .flatten()
}

pub(crate) struct Hsts {
    pub max_age_seconds: u64,
    pub include_subdomains: bool,
    pub preload: bool,
}

pub(crate) enum Error {
    Malformed,
    Conflicting,
}

fn extension_value(value: &str) -> bool {
    if token(value) {
        return true;
    }
    let inner = unquote(value);
    if inner == value {
        return false;
    }
    let mut escaped = false;
    for byte in inner.bytes() {
        if byte == b'"' && !escaped {
            return false;
        }
        escaped = !escaped && byte == b'\\';
    }
    !escaped
}

pub(crate) fn parse_hsts(value: &str) -> Result<Hsts, Error> {
    if !value.bytes().all(|b| matches!(b, b'\t' | b' '..=b'~')) {
        return Err(Error::Malformed);
    }
    // Quoted extension values may contain separators and escaped quotes.
    let mut quoted = false;
    let mut escaped = false;
    let parts = value.split(|ch| {
        if escaped {
            escaped = false;
        } else if ch == '"' {
            quoted = !quoted;
        } else if quoted && ch == '\\' {
            escaped = true;
        }
        !quoted && ch == ';'
    });
    let (mut max_age, mut include_subdomains, mut preload) = (None, false, false);
    let mut seen = BTreeSet::new();
    for part in parts.filter(|part| !part.trim().is_empty()) {
        let Some((name, value)) = directive(part) else {
            return Err(Error::Malformed);
        };
        let name = name.to_ascii_lowercase();
        if !seen.insert(name.clone()) {
            return Err(Error::Conflicting);
        }
        match name.as_str() {
            "max-age" => max_age = seconds(value),
            "includesubdomains" if value.is_none() => include_subdomains = true,
            "preload" if value.is_none() => preload = true,
            "includesubdomains" | "preload" => return Err(Error::Malformed),
            _ if value.is_none_or(extension_value) => {}
            _ => return Err(Error::Malformed),
        }
    }
    Ok(Hsts {
        max_age_seconds: max_age.ok_or(Error::Malformed)?,
        include_subdomains,
        preload,
    })
}

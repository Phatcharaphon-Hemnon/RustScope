use reqwest::{Response, header::CONTENT_TYPE};
use serde_json::{Value, json};

const SECONDS_PER_DAY: i64 = 86_400;

pub(super) fn peer_certificate(response: Option<&Response>) -> Option<&[u8]> {
    response?
        .extensions()
        .get::<reqwest::tls::TlsInfo>()?
        .peer_certificate()
}

fn media_kind(response: &Response) -> Option<&'static str> {
    let mut fields = response.headers().get_all(CONTENT_TYPE).iter();
    let value = fields.next()?.to_str().ok()?;
    if fields.next().is_some() {
        return None;
    }
    let essence = value.split(';').next()?.trim();
    let (kind, subtype) = essence.split_once('/')?;
    let media_token = |token: &str| {
        !token.contains('*') && reqwest::header::HeaderName::from_bytes(token.as_bytes()).is_ok()
    };
    if !media_token(kind) || !media_token(subtype) {
        return None;
    }
    let subtype = subtype.to_ascii_lowercase();
    Some(
        if (kind.eq_ignore_ascii_case("text") && subtype == "html")
            || (kind.eq_ignore_ascii_case("application") && subtype == "xhtml+xml")
        {
            "html"
        } else if (kind.eq_ignore_ascii_case("application") && subtype == "json")
            || subtype.ends_with("+json")
        {
            "json"
        } else {
            "other"
        },
    )
}

fn expiry(der: &[u8]) -> Option<i64> {
    let (remaining, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    remaining
        .is_empty()
        .then(|| cert.validity().not_after.timestamp())
}

fn certificate_summary(expires_at: Option<i64>, now_unix: i64) -> Value {
    let remaining = expires_at.map(|expires_at| expires_at.saturating_sub(now_unix).max(0));
    let advisory = match remaining {
        Some(seconds) if seconds < 30 * SECONDS_PER_DAY => "expiring_soon",
        Some(_) => "none",
        None => "unknown",
    };
    json!({
        "expires_at_unix": expires_at,
        "days_remaining": remaining.map(|seconds| seconds / SECONDS_PER_DAY),
        "advisory": advisory,
    })
}

pub(super) fn summarize(response: Option<&Response>, now_unix: i64) -> Value {
    let status = response.map(Response::status);
    let media = response.and_then(media_kind).unwrap_or("unknown");
    let kind = match status.map(|status| status.as_u16()) {
        Some(300..=303 | 305 | 307 | 308) => "redirect",
        Some(400..=599) => "error",
        Some(_) => media,
        None => "unknown",
    };
    json!({
        "status": status.map(|status| status.as_u16()),
        "kind": kind,
        "media_kind": media,
        "certificate": certificate_summary(peer_certificate(response).and_then(expiry), now_unix),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_advisory_uses_whole_days_and_a_fixed_clock() {
        let now = 1_800_000_000;
        for (days, advisory) in [(29, "expiring_soon"), (30, "none"), (31, "none")] {
            let expires = now + days * SECONDS_PER_DAY;
            let summary = certificate_summary(Some(expires), now);
            assert_eq!(summary["expires_at_unix"], expires);
            assert_eq!(summary["days_remaining"], days);
            assert_eq!(summary["advisory"], advisory);
        }
        assert_eq!(certificate_summary(None, now)["advisory"], "unknown");
    }
}

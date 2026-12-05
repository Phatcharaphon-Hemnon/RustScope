//! Scope validation and bounded, read-only collection of owner-selected resources.
use reqwest::{Client, Url, redirect::Policy};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{net::lookup_host, time::timeout};

const MAX_BODY: usize = 512 * 1024;
const MAX_TIME: Duration = Duration::from_secs(12);
type Error = &'static str;

/// Raw response lives only until the rules produce redacted observations.
pub struct HttpEvidence {
    pub final_url: String,
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

pub struct Scope {
    base: Url,
    expires_at: i64,
    upgrade: bool,
    #[cfg(test)]
    fixture_peer: Option<std::net::SocketAddr>,
}

fn txt_matches(parts: &[Box<[u8]>], token: &str) -> bool {
    parts
        .iter()
        .flat_map(|part| part.iter().copied())
        .eq(token.bytes())
}

pub(crate) fn parse_resource(input: &str) -> Result<Url, Error> {
    if input.len() > 2048
        || input.bytes().any(|b| b <= 32 || b >= 127)
        || input.contains(['%', '\\', '?', '#', '@'])
        || input.split('/').any(|s| matches!(s, "." | ".."))
    {
        return Err("unsupported URL characters");
    }
    let url = Url::parse(input).map_err(|_| "invalid URL")?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url
            .path()
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-_.~".contains(&b))
        || url.path().contains("//")
    {
        return Err("unsupported resource URL");
    }
    Ok(url)
}

/// Keep the origin for display. Paths, query strings and fragments can contain secrets.
pub fn safe_url(input: &str) -> String {
    Url::parse(input)
        .ok()
        .filter(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_else(|| "[redacted]".to_string())
}

// Egress uses public IPv4 only. Reject special-use, multicast and reserved space.
fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !matches!(
        (a, b, c),
        (0 | 10 | 127 | 224..=255, _, _)
            | (100, 64..=127, _)
            | (169, 254, _)
            | (172, 16..=31, _)
            | (192, 0, _)
            | (192, 88, 99)
            | (192, 168, _)
            | (198, 18..=19, _)
            | (198, 51, 100)
            | (203, 0, 113)
    )
}

impl Scope {
    pub fn new(base: &str, expires_at: i64) -> Result<Self, Error> {
        let scope = Self {
            base: parse_resource(base)?,
            expires_at,
            upgrade: false,
            #[cfg(test)]
            fixture_peer: None,
        };
        scope.active()?;
        Ok(scope)
    }

    pub fn with_upgrade(mut self, upgrade: bool) -> Result<Self, Error> {
        if upgrade && (self.base.scheme() != "http" || self.base.port().is_some()) {
            return Err("upgrade requires default HTTP port");
        }
        self.upgrade = upgrade;
        Ok(self)
    }

    pub fn is_https(&self) -> bool {
        self.base.scheme() == "https"
    }

    fn active(&self) -> Result<(), Error> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "invalid clock")?;
        if self.expires_at <= now.as_secs() as i64 {
            Err("scope expired")
        } else {
            Ok(())
        }
    }

    fn allows(&self, url: &Url) -> bool {
        let prefix = self.base.path().trim_end_matches('/');
        (self.base.origin() == url.origin()
            || (self.upgrade
                && url.scheme() == "https"
                && url.port().is_none()
                && url.host() == self.base.host()))
            && (url.path() == prefix
                || url
                    .path()
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/')))
    }

    fn redirect_target(&self, url: &Url, location: &str) -> Result<Url, Error> {
        if location.contains(['%', '\\', '?', '#', '@'])
            || location.bytes().any(|b| b <= 32 || b >= 127)
        {
            return Err("unsupported redirect");
        }
        let next = url.join(location).map_err(|_| "invalid redirect")?;
        if url.scheme() == "https" && next.scheme() == "http" {
            return Err("redirect downgrade");
        }
        let next = parse_resource(next.as_str())?;
        if !self.allows(&next) {
            return Err("outside approved scope");
        }
        Ok(next)
    }

    pub fn contains(&self, resource: &str) -> bool {
        self.active().is_ok() && parse_resource(resource).is_ok_and(|url| self.allows(&url))
    }

    pub fn challenge_url(&self) -> String {
        format!(
            "{}/rustscope-verification.txt",
            self.base.as_str().trim_end_matches('/')
        )
    }

    pub fn dns_challenge_name(&self) -> Option<String> {
        match self.base.host()? {
            url::Host::Domain(host) if host.trim_end_matches('.').contains('.') => {
                let name = format!("_rustscope.{}.", host.trim_end_matches('.'));
                hickory_resolver::proto::rr::Name::from_ascii(&name).ok()?;
                Some(name)
            }
            _ => None,
        }
    }

    pub async fn verify_dns(&self, token: &str) -> Result<(), Error> {
        let resolver = hickory_resolver::TokioResolver::builder_tokio()
            .map_err(|_| "DNS resolver unavailable")?
            .build();
        self.verify_dns_with(&resolver, token).await
    }

    async fn verify_dns_with(
        &self,
        resolver: &hickory_resolver::TokioResolver,
        token: &str,
    ) -> Result<(), Error> {
        self.active()?;
        let name = self
            .dns_challenge_name()
            .ok_or("DNS verification requires a domain name")?;
        let records = timeout(MAX_TIME, resolver.txt_lookup(name))
            .await
            .map_err(|_| "DNS verification timed out")?
            .map_err(|_| "DNS TXT record unavailable")?;
        if records.iter().any(|txt| txt_matches(txt.txt_data(), token)) {
            Ok(())
        } else {
            Err("DNS challenge does not match")
        }
    }

    pub async fn verify(&self, token: &str) -> Result<(), Error> {
        if token.len() < 32
            || token.len() > 128
            || !token
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        {
            return Err("invalid verification token");
        }
        let primary = self.challenge_url();
        self.prove(&primary, token).await?;
        if self.upgrade {
            let secure = primary.replacen("http:", "https:", 1);
            self.prove(&secure, token).await?;
        }
        Ok(())
    }

    async fn prove(&self, url: &str, token: &str) -> Result<(), Error> {
        let proof = self.collect(url, false).await?;
        if proof.status == 200 && proof.body.trim_end_matches(['\r', '\n']) == token {
            Ok(())
        } else {
            Err("control verification failed")
        }
    }

    pub async fn fetch(&self, resource: &str) -> Result<HttpEvidence, Error> {
        self.collect(resource, true).await
    }

    async fn collect(&self, resource: &str, redirects: bool) -> Result<HttpEvidence, Error> {
        let mut url = parse_resource(resource)?;
        timeout(MAX_TIME, async {
            for _ in 0..4 {
                self.active()?;
                if !self.allows(&url) {
                    return Err("outside approved scope");
                }
                let host = url.host_str().ok_or("missing host")?;
                let port = url.port_or_known_default().ok_or("missing port")?;
                let addr = lookup_host((host, port))
                    .await
                    .map_err(|_| "DNS unavailable")?
                    .find(|addr| {
                        #[cfg(test)]
                        if addr.ip().is_loopback() && Some(*addr) == self.fixture_peer {
                            return true;
                        }
                        matches!(addr.ip(), IpAddr::V4(ip) if public_v4(ip))
                    })
                    .ok_or("public IPv4 destination required")?;
                let client = Client::builder()
                    .no_proxy()
                    .redirect(Policy::none())
                    .resolve(host, addr)
                    .timeout(MAX_TIME)
                    .build()
                    .map_err(|_| "client unavailable")?;
                let mut response = client
                    .get(url.clone())
                    .send()
                    .await
                    .map_err(|_| "request failed")?;
                if response.remote_addr() != Some(addr) {
                    return Err("unexpected peer");
                }
                let status = response.status().as_u16();
                if !redirects && status != 200 {
                    return Err(match status {
                        300..=399 => "verification redirected",
                        401 | 403 => "verification forbidden",
                        404 => "verification file missing",
                        _ => "verification HTTP error",
                    });
                }
                if redirects && matches!(status, 301 | 302 | 303 | 307 | 308) {
                    let location = response
                        .headers()
                        .get("location")
                        .and_then(|h| h.to_str().ok())
                        .ok_or("invalid redirect")?;
                    url = self.redirect_target(&url, location)?;
                    continue;
                }
                let mut headers = BTreeMap::new();
                for name in [
                    "content-type",
                    "strict-transport-security",
                    "x-content-type-options",
                ] {
                    let values: Vec<_> = response
                        .headers()
                        .get_all(name)
                        .iter()
                        .map(|v| v.to_str().unwrap_or("invalid"))
                        .collect();
                    if !values.is_empty() {
                        headers.insert(name.to_owned(), values.join(","));
                    }
                }
                let limit = if redirects { MAX_BODY } else { 256 };
                let mut bytes = Vec::new();
                while let Some(chunk) = response.chunk().await.map_err(|_| "incomplete response")? {
                    if chunk.len() > limit - bytes.len() {
                        return Err(if redirects {
                            "response too large"
                        } else {
                            "verification response too large"
                        });
                    }
                    bytes.extend_from_slice(&chunk);
                }
                self.active()?;
                let html = headers.get("content-type").is_some_and(|value| {
                    value
                        .split(';')
                        .next()
                        .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/html"))
                });
                let body = if html || !redirects {
                    String::from_utf8(bytes).map_err(|_| "unsupported text encoding")?
                } else {
                    String::new()
                };
                return Ok(HttpEvidence {
                    final_url: url.to_string(),
                    status,
                    headers,
                    body,
                });
            }
            Err("redirect limit reached")
        })
        .await
        .map_err(|_| "collection timed out")?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reads_only_the_project_challenge_from_dns() {
        use hickory_resolver::{
            config::{NameServerConfig, ResolverConfig},
            name_server::TokioConnectionProvider,
            proto::{
                op::{Message, MessageType},
                rr::{RData, Record, RecordType, rdata::TXT},
                xfer::Protocol,
            },
        };
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut config = ResolverConfig::new();
        config.add_name_server(NameServerConfig::new(
            socket.local_addr().unwrap(),
            Protocol::Udp,
        ));
        let resolver = hickory_resolver::TokioResolver::builder_with_config(
            config,
            TokioConnectionProvider::default(),
        )
        .build();
        let server = tokio::spawn(async move {
            let mut buffer = [0; 2048];
            let (length, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let query = Message::from_vec(&buffer[..length]).unwrap();
            let question = &query.queries()[0];
            assert_eq!(question.name().to_ascii(), "_rustscope.app.example.org.");
            assert_eq!(question.query_type(), RecordType::TXT);
            let mut reply = Message::new();
            reply
                .set_id(query.id())
                .set_message_type(MessageType::Response)
                .set_recursion_available(true)
                .add_query(question.clone())
                .add_answer(Record::from_rdata(
                    question.name().clone(),
                    60,
                    RData::TXT(TXT::new(vec!["project-".into(), "challenge".into()])),
                ));
            socket
                .send_to(&reply.to_vec().unwrap(), peer)
                .await
                .unwrap();
        });
        let scope = Scope::new("https://app.example.org/private", i64::MAX).unwrap();
        assert_eq!(
            scope.verify_dns_with(&resolver, "project-challenge").await,
            Ok(())
        );
        assert_eq!(
            scope.verify_dns_with(&resolver, "another-challenge").await,
            Err("DNS challenge does not match")
        );
        server.await.unwrap();
    }

    #[test]
    fn dns_challenge_binds_to_the_exact_host_and_record_value() {
        let scope = Scope::new("https://app.example.org/private", i64::MAX).unwrap();
        assert_eq!(
            scope.dns_challenge_name().as_deref(),
            Some("_rustscope.app.example.org.")
        );
        let ip = Scope::new("https://192.0.2.1/", i64::MAX).unwrap();
        assert!(ip.dns_challenge_name().is_none());
        let parts = [Box::from(&b"abc"[..]), Box::from(&b"def"[..])];
        assert!(txt_matches(&parts, "abcdef"));
        assert!(!txt_matches(&parts, "abc"));
        assert!(!txt_matches(&parts, "abcdef "));
    }

    #[test]
    fn redirect_scope_and_egress() {
        let scope = Scope::new("https://example.org/app", i64::MAX).unwrap();
        for url in [
            "https://example.org/application",
            "https://example.net/app",
            "https://example.org:8443/app",
            "http://example.org/app",
        ] {
            assert!(!scope.allows(&parse_resource(url).unwrap()));
        }
        assert!(scope.allows(&parse_resource("https://example.org/app/download").unwrap()));
        for url in [
            "http://example.org/app/%252e",
            "http://example.org/app/../admin",
            "http://user@example.org",
            "http://example.org/?password=example",
        ] {
            assert!(parse_resource(url).is_err());
        }
        for ip in [
            "127.0.0.1",
            "169.254.169.254",
            "10.1.1.1",
            "100.64.0.1",
            "192.0.2.1",
            "224.0.0.1",
        ] {
            assert!(!public_v4(ip.parse().unwrap()));
        }
        assert!(public_v4("8.8.8.8".parse().unwrap()));
        assert!(Scope::new("https://example.org", 0).is_err());
        assert_eq!(
            safe_url("https://user:pass@example.org/person/secret?token=x"),
            "https://example.org"
        );
        assert_eq!(
            scope.challenge_url(),
            "https://example.org/app/rustscope-verification.txt"
        );
    }

    #[test]
    fn separately_approved_https_origin() {
        let scope = Scope::new("http://example.org/app", i64::MAX)
            .unwrap()
            .with_upgrade(true)
            .unwrap();
        assert!(scope.contains("https://example.org/app/login"));
        assert!(!scope.contains("https://example.org:8080/app"));
        assert!(!scope.contains("https://example.org/outside"));
    }

    #[test]
    fn approved_upgrade_assesses_final_password_form() {
        use crate::{domain::Outcome, model::Policy, web};
        let scope = Scope::new("http://example.org/app", i64::MAX)
            .unwrap()
            .with_upgrade(true)
            .unwrap();
        let requested = parse_resource("http://example.org/app/login").unwrap();
        assert!(scope.allows(&requested));
        let final_url = scope
            .redirect_target(&requested, "https://example.org/app/sign-in")
            .unwrap();
        let evidence = HttpEvidence {
            final_url: final_url.to_string(),
            status: 200,
            headers: [("content-type".into(), "text/html".into())].into(),
            body: "<form id=login action='/submit'><input type=password></form>".into(),
        };
        let policy = Policy {
            download: false,
            hsts_min: None,
            sri: false,
            expected_form: Some("login".into()),
        };
        let results = web::evaluate(Ok(&evidence), &policy);
        for rule in ["A04-01", "A04-02"] {
            let outcomes: Vec<_> = results
                .iter()
                .filter(|obs| obs.rule == rule)
                .map(|obs| obs.outcome)
                .collect();
            assert_eq!(outcomes, [Outcome::Passed], "{rule}");
        }
    }

    #[tokio::test]
    async fn real_redirect_cannot_leave_approved_path() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let peer = listener.local_addr().unwrap();
        let base = format!("http://{peer}/approved");
        let mut scope = Scope::new(&base, i64::MAX).unwrap();
        scope.fixture_peer = Some(peer);
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let mut count = 0;
            while !buf[..count].windows(4).any(|s| s == b"\r\n\r\n") {
                let n = conn.read(&mut buf[count..]).await.unwrap();
                assert!(n > 0);
                count += n;
            }
            assert!(buf.starts_with(b"GET /approved/start HTTP/1.1\r\n"));
            conn.write_all(b"HTTP/1.1 302 Found\r\nLocation: /outside\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
            listener
        });
        let result = scope.fetch(&format!("{base}/start")).await;
        assert_eq!(result.err(), Some("outside approved scope"));
        let listener = server.await.unwrap().into_std().unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn real_rescan_requires_a_visible_fixed_form() {
        use crate::{
            domain::{ChangeStatus, Round, compare},
            model::Policy,
            web,
        };
        use axum::{Router, http::StatusCode, response::Html, routing::get};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let peer = listener.local_addr().unwrap();
        async fn login(
            axum::extract::State(count): axum::extract::State<std::sync::Arc<AtomicUsize>>,
        ) -> (StatusCode, Html<&'static str>) {
            const INSECURE: &str =
                "<form id=login action='http://example.test/session'><input type=password></form>";
            const FIXED: &str =
                "<form id=login action='https://example.test/session'><input type=password></form>";
            match count.fetch_add(1, Ordering::SeqCst) {
                0 | 2 => (StatusCode::OK, Html(INSECURE)),
                1 => (StatusCode::FORBIDDEN, Html("")),
                3 => (StatusCode::OK, Html(FIXED)),
                _ => (StatusCode::NOT_FOUND, Html("")),
            }
        }
        let route = Router::new()
            .route("/login", get(login))
            .with_state(std::sync::Arc::new(AtomicUsize::new(0)));
        let server = tokio::spawn(axum::serve(listener, route).into_future());
        let resource = format!("http://{peer}/login");
        let mut scope = Scope::new(&resource, i64::MAX).unwrap();
        scope.fixture_peer = Some(peer);
        let policy = Policy {
            download: false,
            hsts_min: None,
            sri: false,
            expected_form: Some("login".into()),
        };
        let mut results = Vec::new();
        for (status, expected) in [
            (200, ChangeStatus::New),
            (403, ChangeStatus::NotComparable),
            (200, ChangeStatus::Persistent),
            (200, ChangeStatus::VerifiedFixed),
        ] {
            let response = scope.fetch(&resource).await.unwrap();
            assert_eq!(response.status, status);
            results.push(web::evaluate(Ok(&response), &policy));
            let rounds = results
                .iter()
                .map(|r| Round {
                    project: "local",
                    target: &resource,
                    version: "1",
                    policy: "unchanged",
                    observations: r,
                })
                .collect::<Vec<_>>();
            let changes = compare(&rounds);
            let form = changes.iter().find(|v| v.rule == "A04-02").unwrap();
            assert_eq!(form.status, expected);
        }
        server.abort();
    }

    #[tokio::test]
    async fn verification_distinguishes_error_pages_from_token_files() {
        use axum::{Router, http::StatusCode, routing::get};
        const TOKEN: &str = "12345678901234567890123456789012";
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let peer = listener.local_addr().unwrap();
        let router = Router::new()
            .route(
                "/missing/rustscope-verification.txt",
                get(|| async { (StatusCode::NOT_FOUND, "error page".repeat(100)) }),
            )
            .route(
                "/fallback/rustscope-verification.txt",
                get(|| async { axum::response::Html("<p>fallback page</p>".repeat(100)) }),
            )
            .route(
                "/valid/rustscope-verification.txt",
                get(|| async { format!("{TOKEN}\n") }),
            );
        let server = tokio::spawn(axum::serve(listener, router).into_future());
        for (path, expected) in [
            ("missing", Err("verification file missing")),
            ("fallback", Err("verification response too large")),
            ("valid", Ok(())),
        ] {
            let mut scope = Scope::new(&format!("http://{peer}/{path}"), i64::MAX).unwrap();
            scope.fixture_peer = Some(peer);
            assert_eq!(scope.verify(TOKEN).await, expected);
        }
        server.abort();
    }

    #[tokio::test]
    async fn rejects_private_and_unapproved_before_connecting() {
        let scope = Scope::new("http://127.0.0.1/approved", i64::MAX).unwrap();
        assert_eq!(
            scope.fetch("http://127.0.0.1/other").await.err(),
            Some("outside approved scope")
        );
        assert_eq!(
            scope.fetch("http://127.0.0.1/approved/file").await.err(),
            Some("public IPv4 destination required")
        );
        assert_eq!(
            scope.verify("short").await.err(),
            Some("invalid verification token")
        );
    }
}

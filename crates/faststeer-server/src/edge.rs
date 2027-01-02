//! Checks that run on every request before routing:
//!
//! - [`header_limits`]: request headers over `20-requirements.md` §9 (16 KiB in total, 100
//!   headers) answer `431 headers_too_large` (FS-N17, S1-09).
//! - [`client_addr`]: the client address of the request ([`ClientAddr`]): the TCP peer, or the
//!   last untrusted `X-Forwarded-For` hop when the peer is in `server.trustedProxies`. The
//!   failure limits, the sign-in limit and audit records use it.
//! - [`credential_limit`]: a request with a sign-in cookie or an API token takes one of its client
//!   address's tokens before the credential is looked up in the store, and gives it back unless the
//!   answer is 401 (S2-09), so a flood of random credentials from one address stops reading the
//!   store after a few failures.
//! - [`login_limit`]: unauthenticated `GET /auth/login` is limited per client address (S1 K-09).
//!   The pending sign-in is an encrypted cookie, so a start writes nothing to the store.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use faststeer_core::error::{ErrorCode, ErrorReply};
use faststeer_core::ids::SESSION_TOKEN_PREFIX;
use faststeer_core::limits;
use ipnet::IpNet;

use crate::ratelimit::Buckets;
use crate::refusal;

/// The client address of a request, set by [`client_addr`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientAddr(pub IpAddr);

/// The `X-Forwarded-For` header.
pub const FORWARDED_FOR: &str = "x-forwarded-for";

/// Proxies whose `X-Forwarded-For` is believed.
#[derive(Clone, Debug, Default)]
pub struct TrustedProxies(Vec<IpNet>);

impl TrustedProxies {
    /// From `server.trustedProxies` (entries that do not parse are skipped; configuration
    /// validation refuses them).
    pub fn new(cidrs: &[String]) -> Self {
        Self(cidrs.iter().filter_map(|c| c.parse().ok()).collect())
    }

    fn trusts(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        self.0.iter().any(|n| n.contains(&ip))
    }

    /// The client address of a request from `peer`: `peer` itself unless it is a trusted proxy;
    /// then the right-most `X-Forwarded-For` entry that is not a trusted proxy (the left-most
    /// one when every entry is trusted). A malformed header counts as absent.
    pub fn client(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        let peer = canonical(peer);
        if !self.trusts(peer) {
            return peer;
        }
        let mut hops = Vec::new();
        for v in headers.get_all(FORWARDED_FOR) {
            let Ok(v) = v.to_str() else { return peer };
            for h in v.split(',') {
                match h.trim().parse::<IpAddr>() {
                    Ok(ip) => hops.push(canonical(ip)),
                    Err(_) => return peer,
                }
                if hops.len() > 32 {
                    return peer;
                }
            }
        }
        let mut client = peer;
        for ip in hops.into_iter().rev() {
            client = ip;
            if !self.trusts(ip) {
                break;
            }
        }
        client
    }
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// The key of a client address in per-client limits: the IPv4 address, or the `/64` of an
/// IPv6 address (one host usually holds a whole `/64`).
pub fn client_key(ip: IpAddr) -> String {
    match canonical(ip) {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

/// Sets [`ClientAddr`] from the TCP peer and, behind a trusted proxy, `X-Forwarded-For`, and the same
/// address for the platform, which shares the turns of token requests between clients.
pub async fn client_addr(
    State(trusted): State<Arc<TrustedProxies>>,
    mut req: Request,
    next: Next,
) -> Response {
    if let Some(peer) = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip())
    {
        let ip = trusted.client(peer, req.headers());
        req.extensions_mut().insert(ClientAddr(ip));
        req.extensions_mut().insert(franshub_http::ClientAddr {
            ip,
            forwarded: ip != canonical(peer),
            unknown: trusted.trusts(ip),
        });
    }
    next.run(req).await
}

/// Whether request headers are within §9: `Err` names the limit that was exceeded.
pub fn check_headers(headers: &HeaderMap) -> Result<(), ErrorReply> {
    let count = headers.len() as u64;
    let bytes: u64 = headers
        .iter()
        .map(|(k, v)| (k.as_str().len() + v.as_bytes().len() + 4) as u64)
        .sum();
    let over = limits::HEADERS_COUNT
        .check(count)
        .and_then(|_| limits::HEADERS_BYTES.check(bytes));
    over.map_err(|e| ErrorReply::new(ErrorCode::HeadersTooLarge, e.to_string()))
}

/// Answers `431 headers_too_large` when the request headers exceed §9.
pub async fn header_limits(req: Request, next: Next) -> Response {
    if let Err(r) = check_headers(req.headers()) {
        tracing::info!(
            code = r.code.as_str(),
            "request refused: headers over the limit"
        );
        return refusal::for_path(req.uri().path(), &r);
    }
    next.run(req).await
}

/// Path of the platform's sign-in start.
pub const LOGIN_PATH: &str = "/auth/login";
/// Sign-ins a client address may start per [`LOGIN_WINDOW_SECONDS`].
pub const LOGINS_PER_WINDOW: u32 = 30;
/// The window of [`LOGINS_PER_WINDOW`]: the lifetime of a pending login.
pub const LOGIN_WINDOW_SECONDS: u32 = 600;

/// Per-client sign-in starts.
pub fn login_buckets() -> Buckets {
    Buckets::new(
        f64::from(LOGINS_PER_WINDOW) / f64::from(LOGIN_WINDOW_SECONDS),
        LOGINS_PER_WINDOW,
    )
}

/// The client address of a request: [`ClientAddr`], else the TCP peer, else `0.0.0.0`.
pub fn remote_of(ext: &axum::http::Extensions) -> IpAddr {
    ext.get::<ClientAddr>()
        .map(|c| c.0)
        .or_else(|| ext.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip()))
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
}

/// Limits `GET /auth/login` per client address.
pub async fn login_limit(
    State(buckets): State<Arc<Buckets>>,
    req: Request,
    next: Next,
) -> Response {
    if req.uri().path() == LOGIN_PATH
        && (req.method() == Method::GET || req.method() == Method::HEAD)
    {
        let key = client_key(remote_of(req.extensions()));
        if let Err(secs) = buckets.take(&key) {
            tracing::info!("sign-in start refused: too many from one client address");
            let r = ErrorReply::new(
                ErrorCode::RateLimited,
                format!(
                    "Too many sign-in attempts from this address; try again in {secs} seconds."
                ),
            )
            .with_retry_after(secs);
            return refusal::json(&r);
        }
    }
    next.run(req).await
}

/// Whether the request carries a credential the platform looks up in the store: a cookie or an
/// `Authorization` header that is not a session token (those are checked in memory).
fn presents_store_credential(headers: &HeaderMap) -> bool {
    if headers.contains_key(header::COOKIE) {
        return true;
    }
    headers.get_all(header::AUTHORIZATION).iter().any(|v| {
        let v = v.as_bytes();
        let value = v
            .iter()
            .position(|b| *b == b' ')
            .map_or(&[][..], |i| &v[i + 1..]);
        !value.starts_with(SESSION_TOKEN_PREFIX.as_bytes())
    })
}

/// Limits failed credential lookups per client address before the store is read (S2-09). A
/// request that presents a sign-in cookie or an API token takes one token of its address's bucket
/// first and is refused with `429` when none is left; the token comes back unless the answer is
/// `401`. A flood of distinct random credentials from one address therefore costs the store about
/// `limits.tokenFailuresPerMinute` reads a minute, and a valid credential from another address is
/// not affected.
pub async fn credential_limit(
    State(buckets): State<Arc<Buckets>>,
    req: Request,
    next: Next,
) -> Response {
    if !presents_store_credential(req.headers()) {
        return next.run(req).await;
    }
    let key = client_key(remote_of(req.extensions()));
    if let Err(secs) = buckets.take(&key) {
        tracing::info!(
            "request refused: too many failed credential checks from one client address"
        );
        let r = crate::session_auth::too_many_failures(secs);
        return refusal::for_path(req.uri().path(), &r);
    }
    let resp = next.run(req).await;
    if resp.status() != StatusCode::UNAUTHORIZED {
        buckets.give_back(&key);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn xff(v: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(FORWARDED_FOR, HeaderValue::from_str(v).unwrap());
        h
    }

    #[test]
    fn forwarded_for_only_from_trusted_proxies() {
        let t = TrustedProxies::new(&["10.0.0.0/8".into(), "fd00::/8".into()]);
        let ingress: IpAddr = "10.1.2.3".parse().unwrap();
        let outside: IpAddr = "198.51.100.7".parse().unwrap();
        assert_eq!(t.client(outside, &xff("203.0.113.9")), outside);
        assert_eq!(
            t.client(ingress, &xff("203.0.113.9")),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            t.client(ingress, &xff("203.0.113.66, 203.0.113.9, 10.9.9.9")),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
        assert_eq!(t.client(ingress, &xff("not-an-ip")), ingress);
        assert_eq!(t.client(ingress, &HeaderMap::new()), ingress);
        assert_eq!(
            t.client("::ffff:10.1.2.3".parse().unwrap(), &xff("203.0.113.9")),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
        let none = TrustedProxies::default();
        assert_eq!(none.client(ingress, &xff("203.0.113.9")), ingress);
    }

    fn from_addr(addr: [u8; 4], headers: &[(&str, &str)]) -> Request {
        let mut b = Request::builder().uri("/api/v1/sessions");
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let mut req = b.body(axum::body::Body::empty()).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((addr, 40000))));
        req
    }

    fn limited(burst: u32, reads: Arc<std::sync::atomic::AtomicUsize>) -> axum::Router {
        use std::sync::atomic::Ordering;
        let handler = move |req: Request| {
            let reads = reads.clone();
            async move {
                reads.fetch_add(1, Ordering::SeqCst);
                let known = req
                    .headers()
                    .get(header::COOKIE)
                    .is_some_and(|c| c == "fs_session=known")
                    || req
                        .headers()
                        .get(header::AUTHORIZATION)
                        .is_some_and(|c| c == "Bearer fst_known");
                if known {
                    StatusCode::OK
                } else {
                    StatusCode::UNAUTHORIZED
                }
            }
        };
        axum::Router::new()
            .fallback(handler)
            .layer(axum::middleware::from_fn_with_state(
                Arc::new(Buckets::per_minute(burst)),
                credential_limit,
            ))
    }

    async fn status(app: &axum::Router, req: Request) -> StatusCode {
        use tower::ServiceExt;
        app.clone().oneshot(req).await.unwrap().status()
    }

    #[tokio::test]
    async fn a_flood_of_random_cookies_from_one_address_reads_the_store_a_few_times() {
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let app = limited(5, reads.clone());
        let mut refused = 0;
        for i in 0..1000 {
            let cookie = format!("fs_session=random{i}");
            let st = status(&app, from_addr([198, 51, 100, 7], &[("cookie", &cookie)])).await;
            match st {
                StatusCode::UNAUTHORIZED => {}
                StatusCode::TOO_MANY_REQUESTS => refused += 1,
                other => panic!("{other}"),
            }
        }
        let n = reads.load(std::sync::atomic::Ordering::SeqCst);
        assert!(n <= 6, "{n} store reads for 1000 random cookies");
        assert!(refused >= 994, "{refused} refused");
    }

    #[tokio::test]
    async fn over_the_limit_a_valid_credential_is_refused_and_another_address_is_not() {
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let app = limited(3, reads.clone());
        for i in 0..3 {
            let bearer = format!("Bearer fst_wrong{i}");
            let st = status(
                &app,
                from_addr([198, 51, 100, 7], &[("authorization", &bearer)]),
            )
            .await;
            assert_eq!(st, StatusCode::UNAUTHORIZED);
        }
        let valid = [("cookie", "fs_session=known")];
        assert_eq!(
            status(&app, from_addr([198, 51, 100, 7], &valid)).await,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            status(&app, from_addr([198, 51, 100, 8], &valid)).await,
            StatusCode::OK
        );
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn successful_lookups_and_session_tokens_cost_nothing() {
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let app = limited(2, reads.clone());
        for _ in 0..50 {
            let ok = from_addr([198, 51, 100, 7], &[("cookie", "fs_session=known")]);
            assert_eq!(status(&app, ok).await, StatusCode::OK);
        }
        for _ in 0..50 {
            let anonymous = from_addr([198, 51, 100, 7], &[]);
            assert_eq!(status(&app, anonymous).await, StatusCode::UNAUTHORIZED);
            let session_token = from_addr(
                [198, 51, 100, 7],
                &[("authorization", "Bearer fss_0123456789abcdef")],
            );
            assert_eq!(status(&app, session_token).await, StatusCode::UNAUTHORIZED);
        }
        let cookie = from_addr([198, 51, 100, 7], &[("cookie", "fs_session=known")]);
        assert_eq!(status(&app, cookie).await, StatusCode::OK);
    }

    #[test]
    fn only_store_credentials_count() {
        let h = |pairs: &[(&str, &str)]| {
            let mut m = HeaderMap::new();
            for (k, v) in pairs {
                m.append(
                    axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                    HeaderValue::from_str(v).unwrap(),
                );
            }
            m
        };
        assert!(!presents_store_credential(&h(&[])));
        assert!(!presents_store_credential(&h(&[(
            "x-faststeer-session-token",
            "fss_x"
        )])));
        assert!(!presents_store_credential(&h(&[(
            "authorization",
            "Bearer fss_x"
        )])));
        assert!(presents_store_credential(&h(&[(
            "authorization",
            "Bearer fst_x"
        )])));
        assert!(presents_store_credential(&h(&[(
            "authorization",
            "Basic abc"
        )])));
        assert!(presents_store_credential(&h(&[("cookie", "a=b")])));
        assert!(presents_store_credential(&h(&[
            ("authorization", "Bearer fss_x"),
            ("authorization", "Bearer fst_y"),
        ])));
    }

    #[test]
    fn client_keys_group_ipv6_by_64() {
        assert_eq!(client_key("198.51.100.7".parse().unwrap()), "198.51.100.7");
        assert_eq!(
            client_key("2001:db8:1:2:aaaa::1".parse().unwrap()),
            client_key("2001:db8:1:2:bbbb::2".parse().unwrap())
        );
        assert_ne!(
            client_key("2001:db8:1:2::1".parse().unwrap()),
            client_key("2001:db8:1:3::1".parse().unwrap())
        );
    }

    #[test]
    fn header_limits_follow_section_9() {
        let mut h = HeaderMap::new();
        h.insert("x-a", HeaderValue::from_static("1"));
        assert!(check_headers(&h).is_ok());
        let big = "a".repeat(16 * 1024);
        h.insert("cookie", HeaderValue::from_str(&big).unwrap());
        let e = check_headers(&h).unwrap_err();
        assert_eq!(e.status(), 431);
        assert!(e.message.contains("request headers"), "{}", e.message);
        let mut many = HeaderMap::new();
        for i in 0..101 {
            many.insert(
                axum::http::HeaderName::from_bytes(format!("x-h{i}").as_bytes()).unwrap(),
                HeaderValue::from_static("1"),
            );
        }
        assert_eq!(check_headers(&many).unwrap_err().status(), 431);
    }
}

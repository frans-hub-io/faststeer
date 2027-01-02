//! Checks that run on every request before routing:
//!
//! - [`header_limits`]: request headers over `20-requirements.md` §9 (16 KiB in total, 100
//!   headers) answer `431 headers_too_large` (FS-N17, S1-09).
//! - [`client_addr`]: the client address of the request ([`ClientAddr`]): the TCP peer, or the
//!   last untrusted `X-Forwarded-For` hop when the peer is in `server.trustedProxies`. The
//!   failure limits, the sign-in limit and audit records use it.
//! - [`sign_in_limit`]: the sign-out and the sign-in callback look a cookie up in the store only
//!   within the failure limit of the client address (S2-09), like every authentication
//!   ([`session_auth::authenticate`]).
//! - [`token_create_limit`]: new managed tokens are limited per creator.
//! - [`login_limit`]: unauthenticated `GET /auth/login` is limited per client address (S1 K-09).
//!   The pending sign-in is an encrypted cookie, so a start writes nothing to the store.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, FromRequestParts, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use faststeer_core::error::{ErrorCode, ErrorReply};
use faststeer_core::limits;
use franshub_auth::Auth;
use ipnet::IpNet;

use crate::credentials::Credential;
use crate::ratelimit::Buckets;
use crate::state::AppState;
use crate::{refusal, session_auth};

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

/// The path of the platform's sign-in callback.
const CALLBACK_PATH: &str = franshub_oidc::CALLBACK_PATH;
/// The path of the platform's sign-out.
const LOGOUT_PATH: &str = "/auth/logout";

/// What the sign-in routes look up in the store by a cookie, without authenticating: the session
/// that a sign-out ends, and the pending sign-in of a callback whose cookie is from a release that
/// kept those in the store.
fn sign_in_lookup(s: &AppState, req: &Request) -> Option<Credential> {
    match req.uri().path() {
        LOGOUT_PATH => session_auth::sign_in_cookie(s, req.headers()),
        CALLBACK_PATH => {
            let name = s.platform.oidc()?.oidc.login_cookie_name();
            franshub_oidc::cookie_value(req.headers(), &name)
                .filter(|v| franshub_oidc::session::looks_like_secret(v))
                .map(|v| Credential::new("login", v))
        }
        _ => None,
    }
}

/// Whether the store did not know what a sign-in route asked it for.
fn unknown_to_the_store(resp: &Response) -> bool {
    if let Some(r) = resp.extensions().get::<franshub_oidc::LogoutResponse>() {
        return !r.logged_out;
    }
    resp.headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|l| l.ends_with("loginError=invalid_state"))
}

/// Holds the failure limit of [`session_auth::authenticate`] on the sign-out and the sign-in
/// callback, which look a cookie up themselves (S2-09), and remembers the cookie of a new sign-in
/// for the client address.
pub async fn sign_in_limit(State(s): State<AppState>, req: Request, next: Next) -> Response {
    let remote = remote_of(req.extensions());
    let callback = req.uri().path() == CALLBACK_PATH;
    let resp = limited_sign_in(&s, remote, req, next).await;
    if callback {
        session_auth::remember_sign_in(&s, remote, resp.headers());
    }
    resp
}

async fn limited_sign_in(s: &AppState, remote: IpAddr, req: Request, next: Next) -> Response {
    let Some(credential) = sign_in_lookup(s, &req) else {
        return next.run(req).await;
    };
    match s.credential_failures.enter(remote, &credential).await {
        Ok(lookup) => {
            let resp = next.run(req).await;
            if unknown_to_the_store(&resp) {
                lookup.failed();
            } else {
                lookup.undecided();
            }
            resp
        }
        Err(seconds) => {
            tracing::info!(
                "request refused: too many failed credential checks from one client address"
            );
            refusal::json(&session_auth::too_many_failures(seconds))
        }
    }
}

/// Limits `POST /api/v1/tokens` like session creates (`limits.createsPerSecond`,
/// `limits.createsBurst`), per creator: a token counts for whoever started its chain of tokens. A
/// new token is remembered for the client address that got it.
pub async fn token_create_limit(State(s): State<AppState>, req: Request, next: Next) -> Response {
    if req.method() != Method::POST || req.uri().path() != TOKENS_PATH {
        return next.run(req).await;
    }
    let (mut parts, body) = req.into_parts();
    let auth = match Auth::from_request_parts(&mut parts, &s).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let key = match s.platform.token_creator(&auth.principal).await {
        Ok(k) => k,
        Err(e) => return e.into_response(),
    };
    if let Err(seconds) = s.token_creates.take(&key) {
        let l = &s.cfg.limits;
        let r = ErrorReply::new(
            ErrorCode::RateLimited,
            format!(
                "Too many new API tokens in a short time (at most {} a second, bursts of {}); try again in {seconds} seconds.",
                l.creates_per_second, l.creates_burst
            ),
        )
        .with_retry_after(seconds);
        return refusal::json(&r);
    }
    let remote = remote_of(&parts.extensions);
    let resp = next.run(Request::from_parts(parts, body)).await;
    if resp.status() != StatusCode::CREATED {
        return resp;
    }
    let (parts, body) = resp.into_parts();
    let bytes = match axum::body::to_bytes(body, CREATED_TOKEN_MAX).await {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(error = %e, "reading the answer with a new API token failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes)
        && let Some(value) = v["token"].as_str()
    {
        session_auth::remember_managed_token(&s, remote, value);
    }
    Response::from_parts(parts, axum::body::Body::from(bytes))
}

/// Largest answer of a token create: a description, scopes and names within the body limit.
const CREATED_TOKEN_MAX: usize = 4 * 1024 * 1024;

/// The collection of managed tokens.
const TOKENS_PATH: &str = "/api/v1/tokens";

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

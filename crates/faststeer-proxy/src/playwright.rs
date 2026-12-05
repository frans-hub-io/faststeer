//! Playwright `connect` pass-through (`30-interfaces.md` §4.2).
//!
//! The upstream handshake runs first: the client gets `101` only after the session pod accepted,
//! and a refusal (Playwright's own `428` on a version mismatch, or any other status) reaches the
//! client with its status and up to 16 KiB of its body. After both handshakes the bytes are copied
//! unparsed in both directions.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use bytes::{Bytes, BytesMut};
use http::header::{
    CONNECTION, CONTENT_TYPE, HOST, HeaderMap, HeaderName, HeaderValue, SEC_WEBSOCKET_ACCEPT,
    SEC_WEBSOCKET_EXTENSIONS, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_PROTOCOL, SEC_WEBSOCKET_VERSION,
    UPGRADE, USER_AGENT,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper::upgrade::{OnUpgrade, Upgraded};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::time::Instant;
use url::form_urlencoded;

use crate::tunnel::{self, CloseGuard};
use crate::{CloseCause, ConnInfo, ProxyHooks, ProxyLimits, Stop};

/// Largest upstream refusal body passed to the client; longer bodies are truncated.
pub const MAX_ERROR_BODY: usize = faststeer_core::limits::UPSTREAM_ERROR_BODY.default as usize;

/// `x-playwright-browser`: browser name (`chromium`, `firefox`, `webkit`).
pub const X_PLAYWRIGHT_BROWSER: HeaderName = HeaderName::from_static("x-playwright-browser");
/// `x-playwright-proxy`: the `exposeNetwork` pattern of the client's SOCKS tunnel.
pub const X_PLAYWRIGHT_PROXY: HeaderName = HeaderName::from_static("x-playwright-proxy");
/// `x-playwright-launch-options`: launch options as JSON.
pub const X_PLAYWRIGHT_LAUNCH_OPTIONS: HeaderName =
    HeaderName::from_static("x-playwright-launch-options");
/// W3C trace context.
pub const TRACEPARENT: HeaderName = HeaderName::from_static("traceparent");

/// The session pod and the values the server decided for this connection.
///
/// The `Option` fields are authoritative: the client's own `x-playwright-launch-options`,
/// `x-playwright-proxy`, `launch-options` and `proxy` are never forwarded, so `None` means "not
/// sent". `browser: None` keeps the client's `browser` query parameter and `x-playwright-browser`
/// header; `traceparent: None` keeps the client's `traceparent` when it is well formed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaywrightTarget {
    /// Pod IP and the run-server port (3000).
    pub addr: SocketAddr,
    /// Filtered launch options (JSON), sent as `x-playwright-launch-options`.
    pub launch_options: Option<String>,
    /// `exposeNetwork` value when the team allows it, sent as `x-playwright-proxy`.
    pub expose_network: Option<String>,
    /// Browser name, sent as the `browser` query parameter and `x-playwright-browser`.
    pub browser: Option<String>,
    /// Trace context for the pod.
    pub traceparent: Option<String>,
}

impl PlaywrightTarget {
    /// A target with only an address.
    pub fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            launch_options: None,
            expose_network: None,
            browser: None,
            traceparent: None,
        }
    }
}

/// How [`proxy_upgrade`] ended, stored in the extensions of the response it returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpgradeOutcome {
    /// `101` returned; `on_open` was called and `on_close` follows exactly once.
    Upgraded,
    /// The client's request is not a WebSocket upgrade (`400`, `426`); the pod was not contacted.
    InvalidRequest,
    /// The pod refused the handshake with this status; status and body were passed through and
    /// `on_upstream_rejected` was called.
    UpstreamRejected(u16),
    /// The pod could not be reached or answered badly (`502`) or too late (`504`).
    UpstreamFailed,
    /// A [`Stop`] signal fired during the handshake (`503`).
    Stopped(CloseCause),
    /// The server passed a target value that is not a valid header value, or the request carries
    /// no upgrade handle (`500`).
    Internal,
}

/// Proxies a Playwright WebSocket upgrade to `t.addr`.
///
/// Call it from the route handler with the whole request (the hyper upgrade handle lives in its
/// extensions; do not use axum's `WebSocketUpgrade` extractor, which takes it). Returns the
/// response for the client; on `101` the pass-through runs in a spawned task that ends on either
/// side's close, an I/O error or `stop`. The response carries an [`UpgradeOutcome`] extension.
/// A bare `CancellationToken` can be passed as `stop` (replica shutdown only).
pub async fn proxy_upgrade<B>(
    mut req: Request<B>,
    t: PlaywrightTarget,
    c: ConnInfo,
    hooks: Arc<dyn ProxyHooks>,
    limits: ProxyLimits,
    stop: impl Into<Stop>,
) -> Response<Body> {
    let stop = stop.into();
    let accept = match check_client_request(&req) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(client_upgrade) = req.extensions_mut().remove::<OnUpgrade>() else {
        tracing::error!("proxy_upgrade called without a hyper upgrade handle");
        return text(
            StatusCode::INTERNAL_SERVER_ERROR,
            "FastSteer: this connection cannot be upgraded to a WebSocket.",
            UpgradeOutcome::Internal,
        );
    };
    let up_req = match upstream_request(req.headers(), req.uri().query(), &t) {
        Ok(r) => r,
        Err(field) => {
            tracing::error!(
                session = %c.session,
                field,
                "target value is not a valid header value"
            );
            return text(
                StatusCode::INTERNAL_SERVER_ERROR,
                "FastSteer: internal error while preparing the browser connection.",
                UpgradeOutcome::Internal,
            );
        }
    };
    drop(req);

    let started = Instant::now();
    let result = tokio::select! {
        biased;
        cause = stop.fired() => {
            let msg = match cause {
                CloseCause::Shutdown => "FastSteer: the broker is shutting down; connect again.",
                _ => "FastSteer: the session ended before the browser accepted the connection.",
            };
            return text(StatusCode::SERVICE_UNAVAILABLE, msg, UpgradeOutcome::Stopped(cause));
        }
        r = tokio::time::timeout(limits.handshake_timeout, upstream_handshake(t.addr, up_req, limits)) => r,
    };
    let upstream = match result {
        Err(_) => {
            tracing::warn!(session = %c.session, "browser server handshake timed out");
            return text(
                StatusCode::GATEWAY_TIMEOUT,
                &format!(
                    "FastSteer: the browser server of session {} did not answer the WebSocket handshake within {} seconds.",
                    c.session,
                    limits.handshake_timeout.as_secs()
                ),
                UpgradeOutcome::UpstreamFailed,
            );
        }
        Ok(Err(e)) => {
            tracing::warn!(session = %c.session, error = %e, "browser server handshake failed");
            return text(
                StatusCode::BAD_GATEWAY,
                &format!(
                    "FastSteer: could not connect to the browser server of session {}: {e}.",
                    c.session
                ),
                UpgradeOutcome::UpstreamFailed,
            );
        }
        Ok(Ok(Handshake::Rejected {
            status,
            content_type,
            body,
        })) => {
            tracing::info!(session = %c.session, status = status.as_u16(), "browser server refused the connection");
            hooks.on_upstream_rejected(&c, status.as_u16());
            let mut r = Response::new(Body::from(body));
            *r.status_mut() = status;
            r.headers_mut().insert(
                CONTENT_TYPE,
                content_type.unwrap_or(HeaderValue::from_static("text/plain; charset=utf-8")),
            );
            r.extensions_mut()
                .insert(UpgradeOutcome::UpstreamRejected(status.as_u16()));
            return r;
        }
        Ok(Ok(Handshake::Accepted { io, headers })) => {
            if headers.get(SEC_WEBSOCKET_ACCEPT) != Some(&accept) {
                tracing::warn!(session = %c.session, "browser server sent a wrong Sec-WebSocket-Accept");
                return text(
                    StatusCode::BAD_GATEWAY,
                    &format!(
                        "FastSteer: the browser server of session {} answered the WebSocket handshake incorrectly.",
                        c.session
                    ),
                    UpgradeOutcome::UpstreamFailed,
                );
            }
            let mut r = Response::new(Body::empty());
            *r.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
            let h = r.headers_mut();
            h.insert(UPGRADE, HeaderValue::from_static("websocket"));
            h.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
            h.insert(SEC_WEBSOCKET_ACCEPT, accept);
            for name in [SEC_WEBSOCKET_PROTOCOL, SEC_WEBSOCKET_EXTENSIONS] {
                for v in headers.get_all(&name) {
                    h.append(name.clone(), v.clone());
                }
            }
            r.extensions_mut().insert(UpgradeOutcome::Upgraded);
            (io, r)
        }
    };
    let (upstream_io, response) = upstream;
    tracing::debug!(
        session = %c.session,
        handshake_ms = started.elapsed().as_millis() as u64,
        "browser server accepted the connection"
    );
    let guard = CloseGuard::open(hooks, c);
    tokio::spawn(async move {
        let client = tokio::select! {
            biased;
            cause = stop.fired() => return guard.finish(cause),
            u = client_upgrade => match u {
                Ok(u) => u,
                Err(e) => {
                    tracing::debug!(error = %e, "client upgrade failed");
                    return guard.finish(CloseCause::ClientClosed);
                }
            },
        };
        let cause = tunnel::run(
            TokioIo::new(client),
            TokioIo::new(upstream_io),
            &stop,
            limits.close_grace,
            &guard.counters,
        )
        .await;
        guard.finish(cause);
    });
    response
}

fn text(status: StatusCode, msg: &str, outcome: UpgradeOutcome) -> Response<Body> {
    let mut r = Response::new(Body::from(format!("{msg}\n")));
    *r.status_mut() = status;
    r.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r.extensions_mut().insert(outcome);
    r
}

fn header_has_token(h: &HeaderMap, name: &HeaderName, token: &str) -> bool {
    h.get_all(name).iter().any(|v| {
        v.to_str()
            .is_ok_and(|s| s.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
    })
}

/// Checks that the client asked for a WebSocket upgrade (RFC 6455 §4.2.1) and returns the
/// `Sec-WebSocket-Accept` the client expects.
fn check_client_request<B>(req: &Request<B>) -> Result<HeaderValue, Response<Body>> {
    let h = req.headers();
    if req.method() != Method::GET
        || req.version() != http::Version::HTTP_11
        || !header_has_token(h, &CONNECTION, "upgrade")
        || !header_has_token(h, &UPGRADE, "websocket")
    {
        return Err(text(
            StatusCode::BAD_REQUEST,
            "FastSteer: this endpoint accepts only a WebSocket upgrade (HTTP/1.1 GET); connect with Playwright's browserType.connect().",
            UpgradeOutcome::InvalidRequest,
        ));
    }
    if h.get(SEC_WEBSOCKET_VERSION).map(HeaderValue::as_bytes) != Some(b"13") {
        let mut r = text(
            StatusCode::UPGRADE_REQUIRED,
            "FastSteer: unsupported WebSocket version; only version 13 is supported.",
            UpgradeOutcome::InvalidRequest,
        );
        r.headers_mut()
            .insert(SEC_WEBSOCKET_VERSION, HeaderValue::from_static("13"));
        return Err(r);
    }
    let key = h.get(SEC_WEBSOCKET_KEY).map(HeaderValue::as_bytes);
    let valid = key.is_some_and(|k| {
        data_encoding::BASE64
            .decode(k)
            .is_ok_and(|raw| raw.len() == 16)
    });
    match key {
        Some(k) if valid => Ok(accept_key(k)),
        _ => Err(text(
            StatusCode::BAD_REQUEST,
            "FastSteer: the Sec-WebSocket-Key header is missing or invalid.",
            UpgradeOutcome::InvalidRequest,
        )),
    }
}

/// `Sec-WebSocket-Accept` for a `Sec-WebSocket-Key`.
pub fn accept_key(key: &[u8]) -> HeaderValue {
    HeaderValue::try_from(tungstenite::handshake::derive_accept_key(key))
        .unwrap_or_else(|_| unreachable!("base64 is a valid header value"))
}

/// The path and query of the upstream request: always `/`, with only the `browser` parameter
/// (the target's, else the client's first one).
pub fn upstream_path_and_query(client_query: Option<&str>, t: &PlaywrightTarget) -> String {
    let browser = t.browser.clone().or_else(|| {
        form_urlencoded::parse(client_query.unwrap_or("").as_bytes())
            .find(|(k, _)| k == "browser")
            .map(|(_, v)| v.into_owned())
    });
    match browser {
        Some(b) => format!(
            "/?{}",
            form_urlencoded::Serializer::new(String::new())
                .append_pair("browser", &b)
                .finish()
        ),
        None => "/".to_string(),
    }
}

fn is_traceparent(v: &[u8]) -> bool {
    let hex = |s: &[u8]| s.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
    v.len() == 55
        && v[2] == b'-'
        && v[35] == b'-'
        && v[52] == b'-'
        && hex(&v[..2])
        && hex(&v[3..35])
        && hex(&v[36..52])
        && hex(&v[53..])
}

/// The headers of the upstream request (the allow-list of §4.2). Anything not listed here, such
/// as `Authorization`, `Cookie`, `Origin` and `X-FastSteer-*`, is dropped. Single-valued client
/// headers forward only their first value, the one the server routed on. Fails with the name of
/// the target field that is not a valid header value.
pub fn upstream_headers(
    client: &HeaderMap,
    t: &PlaywrightTarget,
) -> Result<HeaderMap, &'static str> {
    let mut h = HeaderMap::new();
    h.insert(
        HOST,
        HeaderValue::try_from(t.addr.to_string()).map_err(|_| "addr")?,
    );
    h.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    h.insert(UPGRADE, HeaderValue::from_static("websocket"));
    for name in [USER_AGENT, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_VERSION] {
        if let Some(v) = client.get(&name) {
            h.insert(name, v.clone());
        }
    }
    for name in [SEC_WEBSOCKET_EXTENSIONS, SEC_WEBSOCKET_PROTOCOL] {
        for v in client.get_all(&name) {
            h.append(name.clone(), v.clone());
        }
    }
    let set = |h: &mut HeaderMap, name: HeaderName, v: &Option<String>, field: &'static str| {
        if let Some(v) = v {
            h.insert(name, HeaderValue::try_from(v.as_str()).map_err(|_| field)?);
        }
        Ok::<_, &'static str>(())
    };
    match &t.browser {
        Some(_) => set(&mut h, X_PLAYWRIGHT_BROWSER, &t.browser, "browser")?,
        None => {
            if let Some(v) = client.get(X_PLAYWRIGHT_BROWSER) {
                h.insert(X_PLAYWRIGHT_BROWSER, v.clone());
            }
        }
    }
    set(
        &mut h,
        X_PLAYWRIGHT_PROXY,
        &t.expose_network,
        "expose_network",
    )?;
    set(
        &mut h,
        X_PLAYWRIGHT_LAUNCH_OPTIONS,
        &t.launch_options,
        "launch_options",
    )?;
    match &t.traceparent {
        Some(_) => set(&mut h, TRACEPARENT, &t.traceparent, "traceparent")?,
        None => {
            if let Some(v) = client
                .get(TRACEPARENT)
                .filter(|v| is_traceparent(v.as_bytes()))
            {
                h.insert(TRACEPARENT, v.clone());
            }
        }
    }
    Ok(h)
}

fn upstream_request(
    client: &HeaderMap,
    query: Option<&str>,
    t: &PlaywrightTarget,
) -> Result<Request<Empty<Bytes>>, &'static str> {
    let mut r = Request::new(Empty::new());
    *r.uri_mut() = upstream_path_and_query(query, t)
        .parse()
        .map_err(|_| "browser")?;
    *r.headers_mut() = upstream_headers(client, t)?;
    Ok(r)
}

/// The first `limit` bytes of a body; a cut inside a UTF-8 character of an otherwise valid UTF-8
/// prefix moves back to the character boundary.
pub fn truncate_body(mut b: Bytes, limit: usize) -> Bytes {
    if b.len() <= limit {
        return b;
    }
    b.truncate(limit);
    if let Err(e) = std::str::from_utf8(&b)
        && e.error_len().is_none()
    {
        b.truncate(e.valid_up_to());
    }
    b
}

enum Handshake {
    Accepted {
        io: Upgraded,
        headers: HeaderMap,
    },
    Rejected {
        status: StatusCode,
        content_type: Option<HeaderValue>,
        body: Bytes,
    },
}

#[derive(Debug)]
struct HandshakeError(String);

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn io_reason(e: &std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        ConnectionRefused => "connection refused".into(),
        ConnectionReset => "connection reset".into(),
        TimedOut => "timed out".into(),
        HostUnreachable | NetworkUnreachable => "unreachable".into(),
        _ => e.kind().to_string(),
    }
}

async fn upstream_handshake(
    addr: SocketAddr,
    req: Request<Empty<Bytes>>,
    limits: ProxyLimits,
) -> Result<Handshake, HandshakeError> {
    let tcp = tokio::time::timeout(limits.connect_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| HandshakeError("connect timed out".into()))?
        .map_err(|e| HandshakeError(io_reason(&e)))?;
    let _ = tcp.set_nodelay(true);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .map_err(|e| HandshakeError(e.to_string()))?;
    let conn = AbortOnDrop(tokio::spawn(conn.with_upgrades()));
    let resp = sender
        .send_request(req)
        .await
        .map_err(|_| HandshakeError("the connection closed during the handshake".into()))?;
    if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
        let headers = resp.headers().clone();
        let io = hyper::upgrade::on(resp)
            .await
            .map_err(|e| HandshakeError(e.to_string()))?;
        drop(conn);
        return Ok(Handshake::Accepted { io, headers });
    }
    let status = resp.status();
    let content_type = resp.headers().get(CONTENT_TYPE).cloned();
    let mut body = resp.into_body();
    let mut buf = BytesMut::new();
    while buf.len() <= MAX_ERROR_BODY {
        match body.frame().await {
            Some(Ok(f)) => {
                if let Ok(d) = f.into_data() {
                    buf.extend_from_slice(&d);
                }
            }
            Some(Err(_)) | None => break,
        }
    }
    drop(conn);
    Ok(Handshake::Rejected {
        status,
        content_type,
        body: truncate_body(buf.freeze(), MAX_ERROR_BODY),
    })
}

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> PlaywrightTarget {
        PlaywrightTarget::new("192.0.2.10:3000".parse().unwrap())
    }

    fn client_headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in [
            ("user-agent", "Playwright/1.65.1 (x64; linux) node/22.12"),
            ("user-agent", "Playwright/1.60.0 (smuggled)"),
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ("sec-websocket-version", "13"),
            ("sec-websocket-extensions", "permessage-deflate"),
            ("sec-websocket-protocol", "a"),
            ("sec-websocket-protocol", "b"),
            ("authorization", "Bearer secret"),
            ("cookie", "s=1"),
            ("origin", "https://evil.example"),
            ("x-fastSteer-team", "web"),
            ("x-faststeer-label", "a=b"),
            (
                "x-playwright-launch-options",
                r#"{"executablePath":"/bin/sh"}"#,
            ),
            ("x-playwright-proxy", "*"),
            ("x-playwright-browser", "firefox"),
            ("host", "faststeer.example.com"),
            ("connection", "keep-alive, Upgrade"),
            ("x-forwarded-for", "198.51.100.1"),
            (
                "traceparent",
                "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
            ),
        ] {
            h.append(
                HeaderName::try_from(k).unwrap(),
                HeaderValue::from_static(v),
            );
        }
        h
    }

    #[test]
    fn header_allow_list() {
        let h = upstream_headers(&client_headers(), &target()).unwrap();
        let mut names: Vec<_> = h.keys().map(|k| k.as_str().to_string()).collect();
        names.sort();
        assert_eq!(
            names,
            [
                "connection",
                "host",
                "sec-websocket-extensions",
                "sec-websocket-key",
                "sec-websocket-protocol",
                "sec-websocket-version",
                "traceparent",
                "upgrade",
                "user-agent",
                "x-playwright-browser",
            ]
        );
        assert_eq!(h["host"], "192.0.2.10:3000");
        assert_eq!(h["connection"], "Upgrade");
        assert_eq!(h["upgrade"], "websocket");
        assert_eq!(h.get_all(USER_AGENT).iter().count(), 1);
        assert_eq!(h["user-agent"], "Playwright/1.65.1 (x64; linux) node/22.12");
        assert_eq!(h.get_all(SEC_WEBSOCKET_PROTOCOL).iter().count(), 2);
        assert_eq!(h["x-playwright-browser"], "firefox");
        assert!(h.get(X_PLAYWRIGHT_LAUNCH_OPTIONS).is_none());
        assert!(h.get(X_PLAYWRIGHT_PROXY).is_none());
    }

    #[test]
    fn target_values_override_the_client() {
        let t = PlaywrightTarget {
            launch_options: Some(r#"{"headless":true}"#.into()),
            expose_network: Some("<loopback>".into()),
            browser: Some("chromium".into()),
            traceparent: Some("00-11111111111111111111111111111111-2222222222222222-01".into()),
            ..target()
        };
        let h = upstream_headers(&client_headers(), &t).unwrap();
        assert_eq!(h["x-playwright-launch-options"], r#"{"headless":true}"#);
        assert_eq!(h["x-playwright-proxy"], "<loopback>");
        assert_eq!(h["x-playwright-browser"], "chromium");
        assert_eq!(
            h["traceparent"],
            "00-11111111111111111111111111111111-2222222222222222-01"
        );
        let bad = PlaywrightTarget {
            launch_options: Some("a\nb".into()),
            ..target()
        };
        assert_eq!(
            upstream_headers(&client_headers(), &bad).unwrap_err(),
            "launch_options"
        );
    }

    #[test]
    fn traceparent_syntax() {
        assert!(is_traceparent(
            b"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
        ));
        assert!(!is_traceparent(
            b"00-0AF7651916CD43DD8448EB211C80319C-b7ad6b7169203331-01"
        ));
        assert!(!is_traceparent(b"00-0af7651916cd43dd-01"));
        let mut h = HeaderMap::new();
        h.insert(TRACEPARENT, HeaderValue::from_static("junk"));
        assert!(
            upstream_headers(&h, &target())
                .unwrap()
                .get(TRACEPARENT)
                .is_none()
        );
    }

    #[test]
    fn ipv6_host() {
        let t = PlaywrightTarget::new("[2001:db8::7]:3000".parse().unwrap());
        let h = upstream_headers(&HeaderMap::new(), &t).unwrap();
        assert_eq!(h["host"], "[2001:db8::7]:3000");
    }

    #[test]
    fn query_rewriting() {
        let t = target();
        assert_eq!(upstream_path_and_query(None, &t), "/");
        assert_eq!(upstream_path_and_query(Some(""), &t), "/");
        assert_eq!(
            upstream_path_and_query(
                Some("team=web&launch-options=%7B%7D&proxy=*&browser=webkit&ref=x&browser=firefox"),
                &t
            ),
            "/?browser=webkit"
        );
        assert_eq!(
            upstream_path_and_query(Some("launch-options=%7B%7D&proxy=*"), &t),
            "/"
        );
        let forced = PlaywrightTarget {
            browser: Some("chromium".into()),
            ..target()
        };
        assert_eq!(
            upstream_path_and_query(Some("browser=firefox"), &forced),
            "/?browser=chromium"
        );
        assert_eq!(
            upstream_path_and_query(Some("browser=a%26b%20c&x=1"), &t),
            "/?browser=a%26b+c"
        );
        let r = upstream_request(&HeaderMap::new(), Some("browser=%0d%0a"), &t).unwrap();
        assert_eq!(r.uri().path_and_query().unwrap(), "/?browser=%0D%0A");
    }

    #[test]
    fn body_truncation() {
        let b = Bytes::from_static(b"short");
        assert_eq!(truncate_body(b.clone(), 16), b);
        let long = Bytes::from(vec![b'a'; 20_000]);
        assert_eq!(truncate_body(long, MAX_ERROR_BODY).len(), 16 * 1024);
        let utf8 = Bytes::from("abcé".as_bytes().to_vec());
        assert_eq!(truncate_body(utf8, 4), Bytes::from_static(b"abc"));
        let binary = Bytes::from(vec![0xff; 10]);
        assert_eq!(truncate_body(binary, 4).len(), 4);
        assert_eq!(MAX_ERROR_BODY, 16 * 1024);
    }

    #[test]
    fn accept_key_rfc_example() {
        assert_eq!(
            accept_key(b"dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    fn upgrade_request() -> http::request::Builder {
        Request::get("/playwright")
            .header("connection", "keep-alive, Upgrade")
            .header("upgrade", "WebSocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
    }

    #[test]
    fn client_request_validation() {
        let ok = upgrade_request().body(()).unwrap();
        assert_eq!(
            check_client_request(&ok).unwrap(),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        let plain = Request::get("/playwright").body(()).unwrap();
        let r = check_client_request(&plain).unwrap_err();
        assert_eq!(r.status(), 400);
        assert_eq!(
            r.extensions().get::<UpgradeOutcome>(),
            Some(&UpgradeOutcome::InvalidRequest)
        );
        let post = upgrade_request().method("POST").body(()).unwrap();
        assert_eq!(check_client_request(&post).unwrap_err().status(), 400);
        let mut v8 = upgrade_request().body(()).unwrap();
        v8.headers_mut()
            .insert(SEC_WEBSOCKET_VERSION, HeaderValue::from_static("8"));
        let r = check_client_request(&v8).unwrap_err();
        assert_eq!(r.status(), 426);
        assert_eq!(r.headers()[SEC_WEBSOCKET_VERSION], "13");
        let mut bad_key = upgrade_request().body(()).unwrap();
        bad_key
            .headers_mut()
            .insert(SEC_WEBSOCKET_KEY, HeaderValue::from_static("c2hvcnQ="));
        assert_eq!(check_client_request(&bad_key).unwrap_err().status(), 400);
        let mut no_key = upgrade_request().body(()).unwrap();
        no_key.headers_mut().remove(SEC_WEBSOCKET_KEY);
        assert_eq!(check_client_request(&no_key).unwrap_err().status(), 400);
    }
}

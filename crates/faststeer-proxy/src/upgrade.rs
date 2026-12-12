//! Pieces shared by the WebSocket proxies: checking the client's upgrade request, the response
//! texts, and the outcome stored in each response.

use axum::body::Body;
use http::header::{
    CONNECTION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, SEC_WEBSOCKET_KEY,
    SEC_WEBSOCKET_VERSION, UPGRADE,
};
use http::{Method, Request, Response, StatusCode};

use crate::CloseCause;

/// How a WebSocket proxy call ([`crate::playwright::proxy_upgrade`],
/// [`crate::cdp::proxy_ws`]) ended, stored in the extensions of the response it returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpgradeOutcome {
    /// `101` returned; `on_open` was called and `on_close` follows exactly once.
    Upgraded,
    /// The client's request is not a WebSocket upgrade (`400`, `426`); the pod was not contacted.
    InvalidRequest,
    /// The pod refused the handshake with this status. Playwright: status and body were passed
    /// through and `on_upstream_rejected` was called. CDP: the client got `404` (no such
    /// target) or `502`.
    UpstreamRejected(u16),
    /// The pod could not be reached or answered badly (`502`) or too late (`504`).
    UpstreamFailed,
    /// A [`crate::Stop`] signal fired during the handshake (`503`).
    Stopped(CloseCause),
    /// The server passed a target value that is not a valid header value, or the request carries
    /// no upgrade handle (`500`).
    Internal,
}

/// A plain-text response with an [`UpgradeOutcome`] extension.
pub(crate) fn text(status: StatusCode, msg: &str, outcome: UpgradeOutcome) -> Response<Body> {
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
/// `Sec-WebSocket-Accept` the client expects. `hint` ends the `400` text (which client to use).
pub(crate) fn check_client_request<B>(
    req: &Request<B>,
    hint: &str,
) -> Result<HeaderValue, Response<Body>> {
    let h = req.headers();
    if req.method() != Method::GET
        || req.version() != http::Version::HTTP_11
        || !header_has_token(h, &CONNECTION, "upgrade")
        || !header_has_token(h, &UPGRADE, "websocket")
    {
        return Err(text(
            StatusCode::BAD_REQUEST,
            &format!(
                "FastSteer: this endpoint accepts only a WebSocket upgrade (HTTP/1.1 GET); {hint}"
            ),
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

/// A short reason for a failed connection to the pod, without addresses.
pub(crate) fn io_reason(e: &std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        ConnectionRefused => "connection refused".into(),
        ConnectionReset => "connection reset".into(),
        TimedOut => "timed out".into(),
        HostUnreachable | NetworkUnreachable => "unreachable".into(),
        PermissionDenied => "the broker cannot authenticate to this session pod".into(),
        InvalidData => "no valid DevTools challenge".into(),
        _ => e.kind().to_string(),
    }
}

/// Aborts a spawned task when dropped.
pub(crate) struct AbortOnDrop<T>(pub(crate) tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let check = |r: &Request<()>| check_client_request(r, "hint.");
        let ok = upgrade_request().body(()).unwrap();
        assert_eq!(check(&ok).unwrap(), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        let plain = Request::get("/playwright").body(()).unwrap();
        let r = check(&plain).unwrap_err();
        assert_eq!(r.status(), 400);
        assert_eq!(
            r.extensions().get::<UpgradeOutcome>(),
            Some(&UpgradeOutcome::InvalidRequest)
        );
        let post = upgrade_request().method("POST").body(()).unwrap();
        assert_eq!(check(&post).unwrap_err().status(), 400);
        let mut v8 = upgrade_request().body(()).unwrap();
        v8.headers_mut()
            .insert(SEC_WEBSOCKET_VERSION, HeaderValue::from_static("8"));
        let r = check(&v8).unwrap_err();
        assert_eq!(r.status(), 426);
        assert_eq!(r.headers()[SEC_WEBSOCKET_VERSION], "13");
        let mut bad_key = upgrade_request().body(()).unwrap();
        bad_key
            .headers_mut()
            .insert(SEC_WEBSOCKET_KEY, HeaderValue::from_static("c2hvcnQ="));
        assert_eq!(check(&bad_key).unwrap_err().status(), 400);
        let mut no_key = upgrade_request().body(()).unwrap();
        no_key.headers_mut().remove(SEC_WEBSOCKET_KEY);
        assert_eq!(check(&no_key).unwrap_err().status(), 400);
    }
}

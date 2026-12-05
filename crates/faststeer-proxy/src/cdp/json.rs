//! The DevTools HTTP endpoints (`/json/*`) of a session pod, with WebSocket URLs rewritten to the
//! broker (`30-interfaces.md` §4.3).

use std::time::Duration;

use axum::body::Body;
use faststeer_core::ids::TargetId;
use faststeer_core::limits;
use faststeer_core::policy::{UrlVerdict, check_navigation_url};
use http::header::{CONTENT_TYPE, HeaderValue};
use http::{Method, Response, StatusCode};
use serde_json::{Map, Value};
use tokio::time::Instant;
use url::Url;

use super::CdpTarget;
use super::inspect::POLICY_PREFIX;
use crate::{CloseCause, ConnInfo, ConnStats, ProxyError, ProxyHooks, pod_http};

/// Largest `/json/version`, `/json/list`, `/json/new` answer read from the pod.
pub const MAX_JSON_BODY: usize = 4 * 1024 * 1024;
/// Largest `/json/protocol` answer read from the pod (Chrome's is about 1.6 MB).
pub const MAX_PROTOCOL_BODY: usize = 16 * 1024 * 1024;

const JSON_TIMEOUT: Duration = Duration::from_secs(15);

/// A DevTools HTTP endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonEndpoint {
    /// `GET /json/version`.
    Version,
    /// `GET /json/list` and `GET /json`.
    List,
    /// `GET /json/protocol`.
    Protocol,
    /// `PUT /json/new?<url>`: the raw query as the client sent it (without `?`, possibly
    /// percent-encoded, possibly empty).
    New(String),
    /// `GET /json/activate/<target>`.
    Activate(TargetId),
    /// `GET /json/close/<target>`.
    Close(TargetId),
}

impl JsonEndpoint {
    fn label(&self) -> &'static str {
        match self {
            JsonEndpoint::Version => "/json/version",
            JsonEndpoint::List => "/json/list",
            JsonEndpoint::Protocol => "/json/protocol",
            JsonEndpoint::New(_) => "/json/new",
            JsonEndpoint::Activate(_) => "/json/activate",
            JsonEndpoint::Close(_) => "/json/close",
        }
    }
}

/// A discovery answer that cannot be rewritten.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RewriteError {
    /// Not JSON.
    #[error("the answer is not JSON")]
    NotJson,
    /// JSON, but neither an object nor an array of objects.
    #[error("the answer is not an object or a list of objects")]
    Shape,
}

/// The path of a pod WebSocket URL (`ws://<pod>/devtools/...`), when it has the expected form:
/// scheme `ws`, no query or fragment, and a path of `/devtools/` followed by `[A-Za-z0-9._-]`
/// segments.
pub(crate) fn devtools_path(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("ws://")?;
    let slash = rest.find('/')?;
    let path = &rest[slash..];
    let tail = path.strip_prefix("/devtools/")?;
    let ok = !tail.is_empty()
        && tail.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        });
    ok.then_some(path)
}

/// `ws://<pod>/devtools/<rest>` → `<ws_base>/devtools/<rest>`; `None` when the URL does not have
/// the expected form (the field is then removed rather than leak a pod address).
pub fn rewrite_ws_url(pod_url: &str, ws_base: &Url) -> Option<String> {
    let path = devtools_path(pod_url)?;
    let base = ws_base.as_str().trim_end_matches('/');
    Some(format!("{base}{path}"))
}

fn rewrite_entry(m: &mut Map<String, Value>, ws_base: &Url) {
    m.retain(|k, _| !k.starts_with("devtoolsFrontendUrl"));
    let new = match m.get("webSocketDebuggerUrl") {
        None => return,
        Some(Value::String(s)) => rewrite_ws_url(s, ws_base),
        Some(_) => None,
    };
    match new {
        Some(u) => {
            m.insert("webSocketDebuggerUrl".into(), Value::String(u));
        }
        None => {
            m.remove("webSocketDebuggerUrl");
        }
    }
}

/// Rewrites a `/json/version`, `/json/list` or `/json/new` answer: `webSocketDebuggerUrl` points
/// to the broker (removed when it has an unexpected form) and every `devtoolsFrontendUrl*` field
/// is removed. Other fields are kept as they are. Pure; fuzzed.
pub fn rewrite_discovery(body: &[u8], ws_base: &Url) -> Result<Vec<u8>, RewriteError> {
    let mut v: Value = serde_json::from_slice(body).map_err(|_| RewriteError::NotJson)?;
    match &mut v {
        Value::Object(m) => rewrite_entry(m, ws_base),
        Value::Array(items) => {
            for item in items.iter_mut() {
                match item {
                    Value::Object(m) => rewrite_entry(m, ws_base),
                    _ => return Err(RewriteError::Shape),
                }
            }
        }
        _ => return Err(RewriteError::Shape),
    }
    let mut out = serde_json::to_vec_pretty(&v).map_err(|_| RewriteError::Shape)?;
    out.push(b'\n');
    Ok(out)
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// The URL Chrome opens for `PUT /json/new?<query>`: the query percent-decoded (Chrome's
/// `UnescapeBinaryURLComponent`; `+` stays `+`). `None` when the result is not UTF-8.
pub fn decode_new_url(query: &str) -> Option<String> {
    let b = query.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            out.push(h << 4 | l);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// Percent-encodes everything except unreserved characters, so Chrome's decoding gives back
/// exactly `s`.
fn encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn text(status: StatusCode, msg: &str) -> Response<Body> {
    let mut r = Response::new(Body::from(format!("{msg}\n")));
    *r.status_mut() = status;
    r.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

fn json_response(status: StatusCode, body: Vec<u8>) -> Response<Body> {
    let mut r = Response::new(Body::from(body));
    *r.status_mut() = status;
    r.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=UTF-8"),
    );
    r
}

/// Proxies one DevTools HTTP request to the pod and returns the answer for the client.
///
/// - `Version`, `List`, `New`: the answer is rewritten by [`rewrite_discovery`] with
///   `t.ws_base`.
/// - `New`: the decoded URL must pass `check_navigation_url` (empty opens `about:blank`); a
///   refusal is a `403` text, `on_blocked(c, "/json/new", reason)`, and the pod is not
///   contacted. An allowed URL calls `on_navigation(c, url, "/json/new")` and is forwarded
///   re-encoded, so the pod opens exactly the checked URL. More than 8 KiB of query is a `400`.
/// - `Protocol`, `Activate`, `Close`: passed through.
///
/// The pod request has `Host: <pod address>` and no `Origin`; pod failures are `502`/`504`
/// texts that name the session, never the pod address. `on_open` and `on_close` bracket each
/// request that reaches the pod (cause `ClientClosed`, or `UpstreamError` when it failed).
pub async fn proxy_json(
    e: JsonEndpoint,
    t: &CdpTarget,
    c: &ConnInfo,
    hooks: &dyn ProxyHooks,
) -> Response<Body> {
    let (method, path, max) = match &e {
        JsonEndpoint::Version => (Method::GET, "/json/version".to_string(), MAX_JSON_BODY),
        JsonEndpoint::List => (Method::GET, "/json/list".to_string(), MAX_JSON_BODY),
        JsonEndpoint::Protocol => (Method::GET, "/json/protocol".to_string(), MAX_PROTOCOL_BODY),
        JsonEndpoint::Activate(id) => (Method::GET, format!("/json/activate/{id}"), MAX_JSON_BODY),
        JsonEndpoint::Close(id) => (Method::GET, format!("/json/close/{id}"), MAX_JSON_BODY),
        JsonEndpoint::New(query) => {
            if let Err(err) = limits::JSON_NEW_URL.check(query.len() as u64) {
                return text(StatusCode::BAD_REQUEST, &format!("FastSteer: {err}."));
            }
            let path = match decode_new_url(query) {
                Some(u) if u.is_empty() => "/json/new".to_string(),
                Some(u) => match check_navigation_url(&u) {
                    UrlVerdict::Allowed(url) => {
                        hooks.on_navigation(c, &url, "/json/new");
                        format!("/json/new?{}", encode_component(url.as_str()))
                    }
                    UrlVerdict::Blocked { scheme } => {
                        let reason = if scheme == "invalid" {
                            "the URL is not valid; only http, https and about:blank can be opened"
                                .to_string()
                        } else {
                            format!(
                                "{scheme} URLs cannot be opened; only http, https and about:blank are allowed"
                            )
                        };
                        hooks.on_blocked(c, "/json/new", &reason);
                        return text(StatusCode::FORBIDDEN, &format!("{POLICY_PREFIX}{reason}"));
                    }
                },
                None => {
                    let reason = "the URL is not valid UTF-8";
                    hooks.on_blocked(c, "/json/new", reason);
                    return text(StatusCode::FORBIDDEN, &format!("{POLICY_PREFIX}{reason}"));
                }
            };
            (Method::PUT, path, MAX_JSON_BODY)
        }
    };
    let started = Instant::now();
    hooks.on_open(c);
    let result = pod_http::request(t.addr, method, &path, max, JSON_TIMEOUT).await;
    let finish = |cause: CloseCause, to_client: u64| {
        hooks.on_close(
            c,
            ConnStats {
                bytes_to_browser: 0,
                bytes_to_client: to_client,
                duration: started.elapsed(),
            },
            cause,
        )
    };
    let r = match result {
        Ok(r) => r,
        Err(err) => {
            finish(CloseCause::UpstreamError, 0);
            tracing::warn!(session = %c.session, endpoint = e.label(), error = %err, "DevTools HTTP request failed");
            let status = match err {
                ProxyError::Timeout(_) => StatusCode::GATEWAY_TIMEOUT,
                _ => StatusCode::BAD_GATEWAY,
            };
            return text(
                status,
                &format!(
                    "FastSteer: the browser of session {} did not answer {}: {err}.",
                    c.session,
                    e.label()
                ),
            );
        }
    };
    let rewrite = matches!(
        e,
        JsonEndpoint::Version | JsonEndpoint::List | JsonEndpoint::New(_)
    );
    let resp = if rewrite && r.status.is_success() {
        match rewrite_discovery(&r.body, &t.ws_base) {
            Ok(body) => json_response(r.status, body),
            Err(err) => {
                finish(CloseCause::UpstreamError, 0);
                tracing::warn!(session = %c.session, endpoint = e.label(), error = %err, "DevTools answer could not be rewritten");
                return text(
                    StatusCode::BAD_GATEWAY,
                    &format!(
                        "FastSteer: the browser of session {} answered {} with an unexpected body.",
                        c.session,
                        e.label()
                    ),
                );
            }
        }
    } else {
        let mut resp = Response::new(Body::from(r.body.clone()));
        *resp.status_mut() = r.status;
        let ct = r
            .content_type
            .unwrap_or(HeaderValue::from_static("text/plain; charset=utf-8"));
        resp.headers_mut().insert(CONTENT_TYPE, ct);
        resp
    };
    finish(CloseCause::ClientClosed, r.body.len() as u64);
    resp
}

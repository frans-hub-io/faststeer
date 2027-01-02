//! The DevTools HTTP endpoints (`/json/*`) of a session pod, with WebSocket URLs rewritten to the
//! broker (`30-interfaces.md` §4.3).

use std::borrow::Cow;
use std::fmt;
use std::time::Duration;

use axum::body::{Body, Bytes};
use faststeer_core::audit::NavigationVia;
use faststeer_core::ids::TargetId;
use faststeer_core::limits;
use http::header::{CONTENT_TYPE, HeaderValue};
use http::{Method, Response, StatusCode};
use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::ser::{Serialize, Serializer};
use serde_json::error::Category;
use tokio::time::Instant;
use url::Url;

use super::CdpTarget;
use super::inspect::{POLICY_PREFIX, check_url};
use crate::budget::{BudgetKey, Reservation};
use crate::text::Text;
use crate::{CloseCause, ConnInfo, ConnStats, ProxyError, ProxyHooks, pod_http};

/// Largest `/json/version` answer read from the pod.
pub(crate) const MAX_VERSION_BODY: usize = 16 * 1024;
/// Largest `/json/list` answer.
const MAX_LIST_BODY: usize = limits::JSON_LIST_BODY.default as usize;
/// Largest `/json/new` answer (one target, whose URL is at most 8 KiB).
const MAX_NEW_BODY: usize = 64 * 1024;
/// Largest `/json/activate` and `/json/close` answer.
const MAX_TEXT_BODY: usize = 4 * 1024;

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
    /// JSON, but neither an object nor an array of at most 1024 objects.
    #[error("the answer is not an object or a list of at most 1024 objects")]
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

/// The fields of `/json/version` and of a target in `/json/list` that reach the client. Chrome
/// sends no others besides `devtoolsFrontendUrl*`.
const FIELDS: [&str; 15] = [
    "Android-Package",
    "Browser",
    "Protocol-Version",
    "User-Agent",
    "V8-Version",
    "WebKit-Version",
    "description",
    "faviconUrl",
    "id",
    "parentId",
    "thumbnailUrl",
    "title",
    "type",
    "url",
    WS_URL,
];
const WS_URL: &str = "webSocketDebuggerUrl";
const WS_FIELD: usize = FIELDS.len() - 1;

struct FieldName(Option<usize>);

impl<'de> Deserialize<'de> for FieldName {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = FieldName;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a key")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<FieldName, E> {
                Ok(FieldName(FIELDS.iter().position(|f| *f == v)))
            }
        }
        d.deserialize_str(V)
    }
}

/// One object of a discovery answer: the string values of [`FIELDS`].
pub(crate) struct Entry<'a>([Option<Cow<'a, str>>; FIELDS.len()]);

impl Entry<'_> {
    pub(crate) fn ws_url(&self) -> Option<&str> {
        self.0[WS_FIELD].as_deref()
    }

    fn rewrite(&mut self, ws_base: &Url) {
        self.0[WS_FIELD] = self
            .ws_url()
            .and_then(|u| rewrite_ws_url(u, ws_base))
            .map(Cow::Owned);
    }
}

impl<'de> Deserialize<'de> for Entry<'de> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Entry<'de>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Entry<'de>, A::Error> {
                let mut out = Entry(Default::default());
                while let Some(FieldName(i)) = a.next_key()? {
                    match i {
                        Some(i) => out.0[i] = a.next_value::<Text<'de>>()?.0,
                        None => {
                            a.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(out)
            }
        }
        d.deserialize_map(V)
    }
}

impl Serialize for Entry<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(
            FIELDS
                .iter()
                .zip(&self.0)
                .filter_map(|(k, v)| v.as_ref().map(|v| (k, v))),
        )
    }
}

struct List<'a>(Vec<Entry<'a>>);

impl<'de> Deserialize<'de> for List<'de> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = List<'de>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a list of objects")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<List<'de>, A::Error> {
                let mut out = Vec::new();
                while let Some(e) = a.next_element()? {
                    if out.len() as u64 >= limits::JSON_LIST_ENTRIES.default {
                        return Err(de::Error::custom("too many entries"));
                    }
                    out.push(e);
                }
                Ok(List(out))
            }
        }
        d.deserialize_seq(V)
    }
}

/// Rewrites a `/json/version`, `/json/list` or `/json/new` answer: `webSocketDebuggerUrl` points
/// to the broker (removed when it has an unexpected form), every `devtoolsFrontendUrl*` field is
/// removed, and of the other fields the strings Chrome documents are kept. Pure; fuzzed.
pub fn rewrite_discovery(body: &[u8], ws_base: &Url) -> Result<Vec<u8>, RewriteError> {
    let wrong = |e: serde_json::Error| match e.classify() {
        Category::Data => RewriteError::Shape,
        _ => RewriteError::NotJson,
    };
    let list = body.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'[');
    let out = if list {
        let mut l: List<'_> = serde_json::from_slice(body).map_err(wrong)?;
        l.0.iter_mut().for_each(|e| e.rewrite(ws_base));
        serde_json::to_vec_pretty(&l.0)
    } else {
        let mut e: Entry<'_> = serde_json::from_slice(body).map_err(wrong)?;
        e.rewrite(ws_base);
        serde_json::to_vec_pretty(&e)
    };
    let mut out = out.map_err(|_| RewriteError::Shape)?;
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
    plain(status, format!("{msg}\n"))
}

fn plain(status: StatusCode, body: String) -> Response<Body> {
    let mut r = Response::new(Body::from(body));
    *r.status_mut() = status;
    r.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

/// An answer and the memory reserved for it until the client has read it.
struct Held {
    body: Vec<u8>,
    _reserved: Reservation,
}

impl AsRef<[u8]> for Held {
    fn as_ref(&self) -> &[u8] {
        &self.body
    }
}

fn json_response(body: Vec<u8>, mut reserved: Reservation) -> Response<Body> {
    reserved.shrink(body.len());
    let mut r = Response::new(Body::from(Bytes::from_owner(Held {
        body,
        _reserved: reserved,
    })));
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
/// - `New`: the decoded URL must pass [`check_url`](super::check_url) (empty opens
///   `about:blank`); a refusal is a `403` text, `on_blocked(c, "/json/new", reason)`, and the pod
///   is not contacted. An allowed URL calls `on_navigation(c, url, "json/new")` (the audit `via`
///   of [`NavigationVia::JsonNew`]) and is forwarded re-encoded, so the pod opens exactly the
///   checked URL. More than 8 KiB of query is a `400`.
/// - `Protocol`: answered `404` here and never sent to the pod (the headless shell of CDP
///   session pods aborts on it); clients use the protocol definition they bundle.
/// - `Activate`, `Close`: `200` or `404` with the texts Chrome uses.
///
/// Status and type of an answer are the broker's: `200` with JSON or text, `404` when the browser
/// says so, `502` for any other status; nothing else of the pod's answer reaches the client. A
/// session has one request at a time; others wait, and get a `503` after 15 seconds.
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
        JsonEndpoint::Version => (Method::GET, "/json/version".to_string(), MAX_VERSION_BODY),
        JsonEndpoint::List => (Method::GET, "/json/list".to_string(), MAX_LIST_BODY),
        JsonEndpoint::Protocol => {
            return text(
                StatusCode::NOT_FOUND,
                "FastSteer: /json/protocol is not offered; use the protocol definition bundled with your CDP client.",
            );
        }
        JsonEndpoint::Activate(id) => (Method::GET, format!("/json/activate/{id}"), MAX_TEXT_BODY),
        JsonEndpoint::Close(id) => (Method::GET, format!("/json/close/{id}"), MAX_TEXT_BODY),
        JsonEndpoint::New(query) => {
            if let Err(err) = limits::JSON_NEW_URL.check(query.len() as u64) {
                return text(StatusCode::BAD_REQUEST, &format!("FastSteer: {err}."));
            }
            let path = match decode_new_url(query) {
                Some(u) if u.is_empty() => "/json/new".to_string(),
                Some(u) => match check_url(&u) {
                    Ok(url) => {
                        hooks.on_navigation(c, &url, NavigationVia::JsonNew.as_str());
                        format!("/json/new?{}", encode_component(url.as_str()))
                    }
                    Err(reason) => {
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
            (Method::PUT, path, MAX_NEW_BODY)
        }
    };
    let started = Instant::now();
    let key = BudgetKey {
        session: c.session.clone(),
        team: c.team.clone(),
    };
    let turn = t.budget.json_turn(&key, started + JSON_TIMEOUT).await;
    // The answer and its rewritten copy.
    let reserved = match &turn {
        Ok(_) => t.budget.reserve(&key, 2 * max).await,
        Err(b) => Err(*b),
    };
    let reserved = match reserved {
        Ok(r) => r,
        Err(err) => {
            tracing::warn!(session = %c.session, endpoint = e.label(), "no room for a DevTools HTTP request");
            return text(
                StatusCode::SERVICE_UNAVAILABLE,
                &format!("FastSteer: {err}."),
            );
        }
    };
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
    let done = match (&e, r.status) {
        (JsonEndpoint::Activate(_), StatusCode::OK) => {
            plain(StatusCode::OK, "Target activated".into())
        }
        (JsonEndpoint::Close(_), StatusCode::OK) => {
            plain(StatusCode::OK, "Target is closing".into())
        }
        (JsonEndpoint::Activate(id) | JsonEndpoint::Close(id), StatusCode::NOT_FOUND) => {
            plain(StatusCode::NOT_FOUND, format!("No such target id: {id}"))
        }
        (_, StatusCode::OK) => match rewrite_discovery(&r.body, &t.ws_base) {
            Ok(body) => json_response(body, reserved),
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
        },
        (_, status) => text(
            match status {
                StatusCode::NOT_FOUND => StatusCode::NOT_FOUND,
                _ => StatusCode::BAD_GATEWAY,
            },
            &format!(
                "FastSteer: the browser of session {} answered {} with HTTP {}.",
                c.session,
                e.label(),
                status.as_u16()
            ),
        ),
    };
    finish(CloseCause::ClientClosed, r.body.len() as u64);
    done
}

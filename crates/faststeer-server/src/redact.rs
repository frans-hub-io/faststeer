//! Keeping session tokens out of logs, traces and errors (FS-R23).
//!
//! - [`strip_path_token`] runs before routing: it moves the token of `/cdp/{id}/t/{token}/...`
//!   out of the URI (the path keeps `_` in its place) into a [`PathToken`] extension, so routing,
//!   extractors, `OriginalUri` and anything that prints the request never see it.
//! - [`request_span`] replaces the platform's `request_id` middleware: the `http_request` span
//!   carries the route template of [`template`] instead of the raw path.
//! - Every token the broker hands out is registered with the [`Redactor`]
//!   ([`SessionRedactor::register`]) for bodies and messages that pass through it.

use std::sync::Arc;

use axum::extract::{OriginalUri, Request};
use axum::http::uri::PathAndQuery;
use axum::http::{HeaderValue, Uri};
use axum::middleware::Next;
use axum::response::Response;
use faststeer_core::ids::{SESSION_ID_LEN, SESSION_TOKEN_PREFIX, SessionToken};
use franshub_observe::{REQUEST_ID_HEADER, RequestId};
use franshub_redact::Redactor;
use tracing::Instrument;

/// The placeholder left in the path where the token was.
pub const TOKEN_PLACEHOLDER: &str = "_";

/// Longest accepted incoming `X-Request-Id`.
const MAX_REQUEST_ID: usize = 128;

/// The token of a `/cdp/{id}/t/{token}/...` request, moved out of the URI by
/// [`strip_path_token`]. `Debug` never prints it.
#[derive(Clone)]
pub struct PathToken(pub String);

impl std::fmt::Debug for PathToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PathToken(****)")
    }
}

/// Literal segments kept in route templates after the session id.
const CDP_LITERALS: &[&str] = &[
    "json", "version", "list", "protocol", "new", "activate", "close", "devtools", "browser",
    "page",
];

const SESSION_LITERALS: &[&str] = &["token", "events", "screencast"];

fn looks_like_id(seg: &str) -> bool {
    seg.len() == SESSION_ID_LEN
        && seg
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
}

fn generic(seg: &str) -> &str {
    let safe = !seg.is_empty()
        && seg.len() <= 32
        && !seg.starts_with(SESSION_TOKEN_PREFIX)
        && !looks_like_id(seg)
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if safe { seg } else { "*" }
}

fn cdp_rest(segs: &[&str], out: &mut Vec<String>) {
    let mut prev = "";
    for s in segs {
        let t = match prev {
            "activate" | "close" | "page" => "{target}",
            "browser" => "{browser}",
            _ if CDP_LITERALS.contains(s) => s,
            _ => "*",
        };
        out.push(t.to_string());
        prev = s;
    }
}

/// The route template of a request path for logs and traces: session ids, tokens, target ids
/// and refs become placeholders (`/cdp/{id}/t/{token}/devtools/browser`), unknown segments that
/// could carry data become `*`. Never contains a session token.
pub fn template(path: &str) -> String {
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let mut out: Vec<String> = Vec::new();
    match segs.as_slice() {
        ["cdp"] => return "/cdp".into(),
        [""] => return "/".into(),
        ["cdp", _id, rest @ ..] => {
            out.push("cdp".into());
            out.push("{id}".into());
            match rest {
                ["t", _tok, more @ ..] => {
                    out.push("t".into());
                    out.push("{token}".into());
                    cdp_rest(more, &mut out);
                }
                _ => cdp_rest(rest, &mut out),
            }
        }
        ["api", "v1", "sessions", _id, rest @ ..] => {
            out.extend(["api", "v1", "sessions", "{id}"].map(String::from));
            for s in rest {
                out.push(if SESSION_LITERALS.contains(s) { s } else { "*" }.to_string());
            }
        }
        ["api", "v1", "tokens", _id, rest @ ..] => {
            out.extend(["api", "v1", "tokens", "{id}"].map(String::from));
            for s in rest {
                out.push(generic(s).to_string());
            }
        }
        ["playwright", _minor] => out.extend(["playwright", "{minor}"].map(String::from)),
        ["r", _ref, ..] => out.extend(["r", "{ref}"].map(String::from)),
        ["sessions", _id, ..] => out.extend(["sessions", "{id}"].map(String::from)),
        other => {
            for s in other.iter().take(12) {
                out.push(generic(s).to_string());
            }
            if other.len() > 12 {
                out.push("...".into());
            }
        }
    }
    format!("/{}", out.join("/"))
}

/// Where the token of a `/cdp/{id}/t/{token}...` path is (byte range), if the path has one.
fn path_token_range(path: &str) -> Option<(usize, usize)> {
    let rest = path.strip_prefix("/cdp/")?;
    let id_end = rest.find('/')?;
    let after_id = &rest[id_end..];
    let tok = after_id.strip_prefix("/t/")?;
    let tok_len = tok.find('/').unwrap_or(tok.len());
    let start = "/cdp/".len() + id_end + "/t/".len();
    Some((start, start + tok_len))
}

/// Middleware, outermost and before routing: moves the token of `/cdp/{id}/t/{token}/...` into
/// a [`PathToken`] extension and leaves `_` in the path (also in `OriginalUri`).
pub async fn strip_path_token(mut req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    if let Some((start, end)) = path_token_range(&path) {
        let token = path[start..end].to_string();
        let mut new_path = String::with_capacity(path.len());
        new_path.push_str(&path[..start]);
        new_path.push_str(TOKEN_PLACEHOLDER);
        new_path.push_str(&path[end..]);
        let pq = match req.uri().query() {
            Some(q) => format!("{new_path}?{q}"),
            None => new_path,
        };
        let mut parts = req.uri().clone().into_parts();
        parts.path_and_query = Some(
            pq.parse::<PathAndQuery>()
                .unwrap_or_else(|_| PathAndQuery::from_static("/cdp")),
        );
        let uri = Uri::from_parts(parts).unwrap_or_else(|_| Uri::from_static("/cdp"));
        req.extensions_mut().insert(OriginalUri(uri.clone()));
        *req.uri_mut() = uri;
        req.extensions_mut().insert(PathToken(token));
    }
    next.run(req).await
}

fn valid_request_id(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= MAX_REQUEST_ID
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// Middleware giving every request an id and an `http_request` span with `request_id`,
/// `method` and `route` (the [`template`] of the path, never the raw path), parented to the
/// incoming `traceparent` when OTLP is on. Same contract as `franshub_observe::request_id`.
pub async fn request_span(mut req: Request, next: Next) -> Response {
    let id = req
        .headers()
        .get(REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|v| valid_request_id(v))
        .map(String::from)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let route = template(req.uri().path());
    let span = tracing::info_span!(
        "http_request",
        request_id = %id,
        method = %req.method(),
        route = %route,
    );
    franshub_observe::attach_parent(&span, req.headers());
    req.extensions_mut().insert(RequestId(id.clone()));
    let mut resp = next.run(req).instrument(span).await;
    if let Ok(v) = HeaderValue::from_str(&id) {
        resp.headers_mut().insert(REQUEST_ID_HEADER, v);
    }
    resp
}

/// The broker's [`Redactor`] with the session tokens it handed out registered as literals.
#[derive(Clone, Debug)]
pub struct SessionRedactor(Arc<Redactor>);

impl Default for SessionRedactor {
    fn default() -> Self {
        Self(Arc::new(Redactor::with_defaults()))
    }
}

impl SessionRedactor {
    /// Registers a token so [`SessionRedactor::scrub`] masks it wherever it appears. The
    /// platform keeps the newest 256 literals.
    pub fn register(&self, token: &SessionToken) {
        if let Err(e) = self.0.register_literal(token.expose()) {
            tracing::warn!(error = %e, "registering a session token with the redactor failed");
        }
    }

    /// Text with every registered token masked.
    pub fn scrub(&self, text: &str) -> String {
        self.0.scrub(text).into_owned()
    }

    /// The redactor (for bodies and headers).
    pub fn redactor(&self) -> &Arc<Redactor> {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "k3vq7m2h5xw4n6p7r2t5y7z3ab";
    const TOK: &str = "fss_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn templates_hide_ids_tokens_and_targets() {
        let cases = [
            (
                format!("/cdp/{ID}/t/{TOK}/devtools/browser/abc"),
                "/cdp/{id}/t/{token}/devtools/browser/{browser}",
            ),
            (
                format!("/cdp/{ID}/devtools/page/ABCDEF0123456789ABCDEF0123456789"),
                "/cdp/{id}/devtools/page/{target}",
            ),
            (
                format!("/cdp/{ID}/t/_/json/version"),
                "/cdp/{id}/t/{token}/json/version",
            ),
            (format!("/cdp/{ID}/json/new"), "/cdp/{id}/json/new"),
            (format!("/cdp/{TOK}/{TOK}"), "/cdp/{id}/*"),
            (
                format!("/api/v1/sessions/{ID}/token"),
                "/api/v1/sessions/{id}/token",
            ),
            (
                format!("/api/v1/sessions/{ID}/{TOK}"),
                "/api/v1/sessions/{id}/*",
            ),
            ("/api/v1/sessions".into(), "/api/v1/sessions"),
            ("/playwright/1.65".into(), "/playwright/{minor}"),
            ("/playwright".into(), "/playwright"),
            ("/cdp".into(), "/cdp"),
            ("/r/ci-4821-w3".into(), "/r/{ref}"),
            (format!("/x/{TOK}/{ID}"), "/x/*/*"),
            ("/".into(), "/"),
        ];
        for (path, want) in cases {
            assert_eq!(template(&path), want, "{path}");
            assert!(!template(&path).contains("fss_"));
        }
    }

    #[test]
    fn path_token_location() {
        let p = format!("/cdp/{ID}/t/{TOK}/json/version");
        let (a, b) = path_token_range(&p).unwrap();
        assert_eq!(&p[a..b], TOK);
        let p = format!("/cdp/{ID}/t/{TOK}");
        let (a, b) = path_token_range(&p).unwrap();
        assert_eq!(&p[a..b], TOK);
        assert!(path_token_range(&format!("/cdp/{ID}/json/version")).is_none());
        assert!(path_token_range("/cdp").is_none());
        assert!(path_token_range("/playwright/t/x").is_none());
    }

    #[test]
    fn path_token_debug_is_masked() {
        assert_eq!(format!("{:?}", PathToken(TOK.into())), "PathToken(****)");
    }
}

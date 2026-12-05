//! `Host` allow-list (421 `misdirected_host`, against DNS rebinding) and the `Origin` check of
//! every WebSocket route (FS-N9, `30-interfaces.md` §3.3).

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{HeaderMap, header};
use axum::middleware::Next;
use axum::response::Response;
use faststeer_core::error::{ErrorCode, ErrorReply};

use crate::refusal;

/// The `Host` values the broker answers.
#[derive(Clone, Debug, Default)]
pub struct HostAllowList {
    entries: Vec<String>,
}

/// The refusal of a foreign `Host`. It never repeats the value.
pub fn misdirected() -> ErrorReply {
    ErrorReply::new(
        ErrorCode::MisdirectedHost,
        "This FastSteer installation does not answer for the host name in the request; use the address your FastSteer admin published.",
    )
}

/// The refusal of a foreign `Origin` on a WebSocket route.
pub fn foreign_origin() -> ErrorReply {
    ErrorReply::new(
        ErrorCode::Forbidden,
        "WebSocket connections from this web page's origin are not allowed.",
    )
}

fn split_host(h: &str) -> (&str, Option<&str>) {
    if let Some(rest) = h.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return (h, None);
        };
        let host = &h[..end + 2];
        let port = h[end + 2..].strip_prefix(':');
        return (host, port);
    }
    match h.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => (host, Some(port)),
        _ => (h, None),
    }
}

impl HostAllowList {
    /// A list of `host` or `host:port` entries (case-insensitive). Empty allows every host.
    pub fn new(entries: Vec<String>) -> Self {
        Self {
            entries: entries
                .into_iter()
                .map(|e| e.trim().to_ascii_lowercase())
                .filter(|e| !e.is_empty())
                .collect(),
        }
    }

    /// Whether `host` (a `Host` header value) is allowed: an entry with a port must match
    /// exactly, an entry without a port matches the host name on any port.
    pub fn allows(&self, host: Option<&str>) -> bool {
        if self.entries.is_empty() {
            return true;
        }
        let Some(h) = host.map(|h| h.trim().to_ascii_lowercase()) else {
            return false;
        };
        let (name, _) = split_host(&h);
        self.entries.iter().any(|e| {
            let (en, ep) = split_host(e);
            match ep {
                Some(_) => *e == h,
                None => en == name,
            }
        })
    }
}

/// The request's host: the `Host` header, or the URI authority (HTTP/2).
pub fn request_host<'a>(headers: &'a HeaderMap, uri: &'a axum::http::Uri) -> Option<&'a str> {
    headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| uri.authority().map(|a| a.as_str()))
}

/// Middleware refusing requests whose `Host` is not allowed: 421, `text/plain` on the
/// WebSocket route families, JSON elsewhere.
pub async fn host_allow_list(
    State(allowed): State<Arc<HostAllowList>>,
    req: Request,
    next: Next,
) -> Response {
    if allowed.allows(request_host(req.headers(), req.uri())) {
        return next.run(req).await;
    }
    tracing::info!(
        route = %crate::redact::template(req.uri().path()),
        "request refused: host not allowed"
    );
    refusal::for_path(req.uri().path(), &misdirected())
}

/// Whether the `Origin` of a WebSocket upgrade is acceptable: absent (Playwright, Puppeteer and
/// agent clients send none), or exactly one of `allowed` (the public URL's origin and
/// `server.allowedOrigins`). `null` and anything unparsable are refused.
pub fn ws_origin_allowed(headers: &HeaderMap, allowed: &[String]) -> bool {
    let Some(v) = headers.get(header::ORIGIN) else {
        return true;
    };
    let Ok(o) = v.to_str() else {
        return false;
    };
    let o = o.trim().trim_end_matches('/');
    allowed.iter().any(|a| a.eq_ignore_ascii_case(o))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn host_matching() {
        let l = HostAllowList::new(vec![
            "FastSteer.example.com".into(),
            "127.0.0.1:18080".into(),
            "[2001:db8::1]".into(),
        ]);
        assert!(l.allows(Some("faststeer.example.com")));
        assert!(l.allows(Some("faststeer.example.com:443")));
        assert!(l.allows(Some("FASTSTEER.EXAMPLE.COM")));
        assert!(l.allows(Some("127.0.0.1:18080")));
        assert!(!l.allows(Some("127.0.0.1:18081")));
        assert!(!l.allows(Some("127.0.0.1")));
        assert!(l.allows(Some("[2001:db8::1]:8080")));
        assert!(!l.allows(Some("evil.example")));
        assert!(!l.allows(Some("faststeer.example.com.evil.example")));
        assert!(!l.allows(None));
        assert!(HostAllowList::default().allows(Some("anything.example")));
    }

    #[test]
    fn origin_matching() {
        let allowed = vec!["https://faststeer.example.com".to_string()];
        let mut h = HeaderMap::new();
        assert!(ws_origin_allowed(&h, &allowed));
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://faststeer.example.com"),
        );
        assert!(ws_origin_allowed(&h, &allowed));
        for bad in [
            "https://evil.example",
            "null",
            "http://faststeer.example.com",
            "https://faststeer.example.com.evil.example",
        ] {
            h.insert(header::ORIGIN, HeaderValue::from_static(bad));
            assert!(!ws_origin_allowed(&h, &allowed), "{bad}");
        }
    }
}

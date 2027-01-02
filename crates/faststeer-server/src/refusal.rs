//! Refusals: `text/plain` bodies before a WebSocket upgrade (Playwright and CDP clients print
//! them) and the JSON body of the REST API (`30-interfaces.md` §2.6).

use axum::body::Body;
use axum::http::{HeaderValue, Response, StatusCode, header};
use axum::response::IntoResponse;
use faststeer_core::error::{ErrorCode, ErrorReply};
use franshub_http::ApiError;

use crate::redact::scrub_tokens;

/// The `text/plain` refusal for a reply, with `Retry-After` when it has one. Anything shaped
/// like a session token is masked ([`scrub_tokens`]).
pub fn text(r: &ErrorReply) -> Response<Body> {
    let mut resp = Response::new(Body::from(scrub_tokens(&r.text()).into_owned()));
    *resp.status_mut() = StatusCode::from_u16(r.status()).unwrap_or(StatusCode::BAD_REQUEST);
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(s) = r.retry_after_seconds {
        h.insert(header::RETRY_AFTER, HeaderValue::from(s));
    }
    if r.code == ErrorCode::Unauthorized {
        h.insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    resp
}

/// The JSON refusal of the REST API: `{"code", "message", "details"?}` with `Retry-After` when
/// the reply has one and `WWW-Authenticate: Bearer` on 401. The message is scrubbed like
/// [`text`].
pub fn json(r: &ErrorReply) -> Response<Body> {
    to_platform(r).into_response()
}

/// A FastSteer reply as the platform's error, for the platform's own routes.
pub fn to_platform(r: &ErrorReply) -> ApiError {
    let status = StatusCode::from_u16(r.status()).unwrap_or(StatusCode::BAD_REQUEST);
    let mut e = ApiError::new(
        status,
        r.code.as_str(),
        scrub_tokens(&r.message).into_owned(),
    );
    if let Some(d) = &r.details {
        e = e.with_details(d.clone());
    }
    if let Some(s) = r.retry_after_seconds {
        e = e.with_header(header::RETRY_AFTER, HeaderValue::from(s));
    }
    if r.code == ErrorCode::Unauthorized {
        e = e.with_header(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    e
}

/// An [`ErrorReply`] answered as JSON (REST handlers return `Result<_, Reply>`).
#[derive(Debug)]
pub struct Reply(pub ErrorReply);

impl From<ErrorReply> for Reply {
    fn from(r: ErrorReply) -> Self {
        Self(r)
    }
}

impl From<faststeer_core::policy::PolicyError> for Reply {
    fn from(e: faststeer_core::policy::PolicyError) -> Self {
        Self(e.into())
    }
}

impl IntoResponse for Reply {
    fn into_response(self) -> axum::response::Response {
        json(&self.0)
    }
}

/// A platform authentication failure as a FastSteer reply: every 401 is the uniform one.
pub fn from_platform(e: &ApiError) -> ErrorReply {
    match e.status() {
        StatusCode::UNAUTHORIZED => ErrorReply::unauthorized(),
        StatusCode::FORBIDDEN => ErrorReply::new(ErrorCode::Forbidden, e.body().message.clone()),
        StatusCode::SERVICE_UNAVAILABLE => {
            ErrorReply::new(ErrorCode::Unavailable, e.body().message.clone())
        }
        _ => ErrorReply::new(ErrorCode::BadRequest, e.body().message.clone()),
    }
}

/// Whether a path belongs to a WebSocket route family whose refusals are `text/plain`.
pub fn is_text_route(path: &str) -> bool {
    let first = path.trim_start_matches('/').split('/').next().unwrap_or("");
    first == "playwright" || first == "cdp"
}

/// The refusal for `path`: text for `/playwright` and `/cdp`, JSON elsewhere.
pub fn for_path(path: &str, r: &ErrorReply) -> Response<Body> {
    if is_text_route(path) {
        text(r)
    } else {
        json(r)
    }
}

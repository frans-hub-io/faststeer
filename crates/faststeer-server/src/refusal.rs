//! Refusals of WebSocket routes before the upgrade: `text/plain` bodies that Playwright and CDP
//! clients print (`30-interfaces.md` §2.6).

use axum::body::Body;
use axum::http::{HeaderValue, Response, StatusCode, header};
use faststeer_core::error::{ErrorCode, ErrorReply};
use franshub_http::ApiError;

/// The `text/plain` refusal for a reply, with `Retry-After` when it has one.
pub fn text(r: &ErrorReply) -> Response<Body> {
    let mut resp = Response::new(Body::from(r.text()));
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
    resp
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

//! Error codes of the REST, MCP and WebSocket APIs and the reply they produce.
//!
//! REST and MCP send the platform body `{"code", "message", "details"?}`; WebSocket routes refuse
//! before the upgrade with a `text/plain` body ([`ErrorReply::text`]).

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::backend::{BackendError, StartFailure};
use crate::ids::IdError;
use crate::model::{EndReason, PlaywrightMinor};

/// Every error code of the API (`30-interfaces.md` §2.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// 401: authentication failed, including every session-token failure.
    Unauthorized,
    /// 403: missing permission or foreign `Origin`.
    Forbidden,
    /// 421: `Host` not in `server.allowedHosts`.
    MisdirectedHost,
    /// 404: unknown route or a session the caller may not see.
    NotFound,
    /// 400: invalid field (`details.field`).
    BadRequest,
    /// 400: several teams possible and none named (`details.teams`).
    TeamRequired,
    /// 400: no parseable `User-Agent` and no path override.
    PlaywrightVersionUnknown,
    /// 428: Playwright minor not in the image map (`details.supported`).
    PlaywrightVersionUnsupported,
    /// 403: browser not in the team policy.
    BrowserNotAllowed,
    /// 403: session kind not in the team policy.
    KindNotAllowed,
    /// 409: attach before Ready.
    SessionNotReady,
    /// 409: control connections at the limit.
    TooManyAttachments,
    /// 410: session ended (`details.reason`).
    SessionEnded,
    /// 413: body over the limit (`details.limit` in bytes).
    PayloadTooLarge,
    /// 431: headers over the limit.
    HeadersTooLarge,
    /// 429: team queue full.
    QueueFull,
    /// 429: per-user limit reached.
    UserLimit,
    /// 429: rate limited (`Retry-After`).
    RateLimited,
    /// 502: the session failed to start (`details.reason`, `details.message`).
    StartupFailed,
    /// 502: pod unreachable after Ready.
    UpstreamUnavailable,
    /// 503: waited the team's `queue.maxWaitSeconds` (`Retry-After`).
    QueueTimeout,
    /// 503: egress probe failed and `egress.verify: required`.
    EgressNotEnforced,
    /// 503: Kubernetes API unreachable, cache not synced, or shutting down.
    Unavailable,
}

impl ErrorCode {
    /// Every code.
    pub const ALL: &'static [ErrorCode] = &[
        ErrorCode::Unauthorized,
        ErrorCode::Forbidden,
        ErrorCode::MisdirectedHost,
        ErrorCode::NotFound,
        ErrorCode::BadRequest,
        ErrorCode::TeamRequired,
        ErrorCode::PlaywrightVersionUnknown,
        ErrorCode::PlaywrightVersionUnsupported,
        ErrorCode::BrowserNotAllowed,
        ErrorCode::KindNotAllowed,
        ErrorCode::SessionNotReady,
        ErrorCode::TooManyAttachments,
        ErrorCode::SessionEnded,
        ErrorCode::PayloadTooLarge,
        ErrorCode::HeadersTooLarge,
        ErrorCode::QueueFull,
        ErrorCode::UserLimit,
        ErrorCode::RateLimited,
        ErrorCode::StartupFailed,
        ErrorCode::UpstreamUnavailable,
        ErrorCode::QueueTimeout,
        ErrorCode::EgressNotEnforced,
        ErrorCode::Unavailable,
    ];

    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::Unauthorized => "unauthorized",
            ErrorCode::Forbidden => "forbidden",
            ErrorCode::MisdirectedHost => "misdirected_host",
            ErrorCode::NotFound => "not_found",
            ErrorCode::BadRequest => "bad_request",
            ErrorCode::TeamRequired => "team_required",
            ErrorCode::PlaywrightVersionUnknown => "playwright_version_unknown",
            ErrorCode::PlaywrightVersionUnsupported => "playwright_version_unsupported",
            ErrorCode::BrowserNotAllowed => "browser_not_allowed",
            ErrorCode::KindNotAllowed => "kind_not_allowed",
            ErrorCode::SessionNotReady => "session_not_ready",
            ErrorCode::TooManyAttachments => "too_many_attachments",
            ErrorCode::SessionEnded => "session_ended",
            ErrorCode::PayloadTooLarge => "payload_too_large",
            ErrorCode::HeadersTooLarge => "headers_too_large",
            ErrorCode::QueueFull => "queue_full",
            ErrorCode::UserLimit => "user_limit",
            ErrorCode::RateLimited => "rate_limited",
            ErrorCode::StartupFailed => "startup_failed",
            ErrorCode::UpstreamUnavailable => "upstream_unavailable",
            ErrorCode::QueueTimeout => "queue_timeout",
            ErrorCode::EgressNotEnforced => "egress_not_enforced",
            ErrorCode::Unavailable => "unavailable",
        }
    }

    /// The HTTP status.
    pub fn status(self) -> u16 {
        match self {
            ErrorCode::Unauthorized => 401,
            ErrorCode::Forbidden | ErrorCode::BrowserNotAllowed | ErrorCode::KindNotAllowed => 403,
            ErrorCode::MisdirectedHost => 421,
            ErrorCode::NotFound => 404,
            ErrorCode::BadRequest
            | ErrorCode::TeamRequired
            | ErrorCode::PlaywrightVersionUnknown => 400,
            ErrorCode::PlaywrightVersionUnsupported => 428,
            ErrorCode::SessionNotReady | ErrorCode::TooManyAttachments => 409,
            ErrorCode::SessionEnded => 410,
            ErrorCode::PayloadTooLarge => 413,
            ErrorCode::HeadersTooLarge => 431,
            ErrorCode::QueueFull | ErrorCode::UserLimit | ErrorCode::RateLimited => 429,
            ErrorCode::StartupFailed | ErrorCode::UpstreamUnavailable => 502,
            ErrorCode::QueueTimeout | ErrorCode::EgressNotEnforced | ErrorCode::Unavailable => 503,
        }
    }

    /// The `reason` label of `faststeer_admission_refused_total` for codes that refuse a new
    /// session; `None` for the others.
    pub fn admission_reason(self) -> Option<&'static str> {
        Some(match self {
            ErrorCode::QueueFull => "queue_full",
            ErrorCode::UserLimit => "user_limit",
            ErrorCode::RateLimited => "rate_limited",
            ErrorCode::EgressNotEnforced => "egress_not_enforced",
            ErrorCode::Forbidden | ErrorCode::BrowserNotAllowed | ErrorCode::KindNotAllowed => {
                "forbidden"
            }
            ErrorCode::PlaywrightVersionUnsupported => "version_unsupported",
            ErrorCode::PlaywrightVersionUnknown => "version_unknown",
            ErrorCode::BadRequest | ErrorCode::TeamRequired => "bad_request",
            ErrorCode::QueueTimeout => "queue_timeout",
            ErrorCode::Unavailable => "unavailable",
            ErrorCode::StartupFailed => "startup_failed",
            _ => return None,
        })
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An error as the API answers it. Messages are plain English and never contain tokens,
/// cookies, headers or full URLs.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ErrorReply {
    /// Code.
    pub code: ErrorCode,
    /// Human-readable message.
    pub message: String,
    /// Machine-readable details, such as `{"field": "ttl.maxSeconds"}`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
    /// Seconds for the `Retry-After` header.
    #[serde(skip)]
    pub retry_after_seconds: Option<u64>,
}

/// The uniform message of every authentication failure.
pub const UNAUTHORIZED_MESSAGE: &str =
    "Authentication is required: send a valid API token or session token.";
/// The uniform message for sessions that do not exist or are not visible to the caller.
pub const NOT_FOUND_MESSAGE: &str = "No such session.";

impl ErrorReply {
    /// A reply with a code and message.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: None,
            retry_after_seconds: None,
        }
    }

    /// With details.
    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    /// With a `Retry-After` value.
    pub fn with_retry_after(mut self, seconds: u64) -> Self {
        self.retry_after_seconds = Some(seconds);
        self
    }

    /// The HTTP status.
    pub fn status(&self) -> u16 {
        self.code.status()
    }

    /// The uniform 401 (it never says whether a session exists).
    pub fn unauthorized() -> Self {
        Self::new(ErrorCode::Unauthorized, UNAUTHORIZED_MESSAGE)
    }

    /// The uniform 404 for sessions.
    pub fn session_not_found() -> Self {
        Self::new(ErrorCode::NotFound, NOT_FOUND_MESSAGE)
    }

    /// 400 naming the field.
    pub fn bad_field(field: &str, message: impl Into<String>) -> Self {
        Self::new(ErrorCode::BadRequest, message).with_details(json!({ "field": field }))
    }

    /// 410 with the end reason.
    pub fn session_ended(reason: Option<EndReason>) -> Self {
        let reason = reason.unwrap_or(EndReason::Unknown);
        Self::new(
            ErrorCode::SessionEnded,
            format!("The session has ended ({reason})."),
        )
        .with_details(json!({ "reason": reason }))
    }

    /// 413 naming the limit in bytes.
    pub fn payload_too_large(limit_bytes: u64) -> Self {
        Self::new(
            ErrorCode::PayloadTooLarge,
            format!("The request body is larger than the limit of {limit_bytes} bytes."),
        )
        .with_details(json!({ "limit": limit_bytes }))
    }

    /// 409 when the control connections of a session are at the limit.
    pub fn too_many_attachments(limit: u32) -> Self {
        Self::new(
            ErrorCode::TooManyAttachments,
            format!("The session already has {limit} control connections, the limit."),
        )
        .with_details(json!({ "limit": limit }))
    }

    /// 400 when the caller may create in several teams and named none.
    pub fn team_required(teams: &[crate::ids::TeamName]) -> Self {
        Self::new(
            ErrorCode::TeamRequired,
            "You may create sessions in several teams; name one with the team field, the X-FastSteer-Team header or the team query parameter.",
        )
        .with_details(json!({ "teams": teams }))
    }

    /// 428 listing the supported minors.
    pub fn version_unsupported(message: String, supported: &[PlaywrightMinor]) -> Self {
        Self::new(ErrorCode::PlaywrightVersionUnsupported, message)
            .with_details(json!({ "supported": supported }))
    }

    /// The plain-text body for refusals before a WebSocket upgrade: `FastSteer: <message>`.
    pub fn text(&self) -> String {
        if self.message.starts_with("FastSteer:") {
            self.message.clone()
        } else {
            format!("FastSteer: {}", self.message)
        }
    }
}

impl fmt::Display for ErrorReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ErrorReply {}

impl From<BackendError> for ErrorReply {
    fn from(e: BackendError) -> Self {
        match e {
            BackendError::NotFound => ErrorReply::session_not_found(),
            BackendError::Conflict => Self::new(
                ErrorCode::SessionNotReady,
                "The session is not ready for this request yet.",
            ),
            BackendError::Forbidden(m) => Self::new(ErrorCode::Forbidden, m),
            BackendError::Unavailable(m) => Self::new(ErrorCode::Unavailable, m),
            BackendError::Invalid(m) => Self::new(ErrorCode::BadRequest, m),
        }
    }
}

impl From<StartFailure> for ErrorReply {
    fn from(f: StartFailure) -> Self {
        Self::new(
            ErrorCode::StartupFailed,
            format!("The browser session failed to start ({}).", f.reason),
        )
        .with_details(json!({ "reason": f.reason, "message": f.message }))
    }
}

impl From<IdError> for ErrorReply {
    fn from(e: IdError) -> Self {
        let field = match e {
            IdError::SessionId => "sessionId",
            IdError::SessionToken => "token",
            IdError::TeamName => "team",
            IdError::ClientRef => "ref",
            IdError::TargetId => "target",
        };
        ErrorReply::bad_field(field, e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::TeamName;

    #[test]
    fn code_table() {
        let table: &[(&str, u16)] = &[
            ("unauthorized", 401),
            ("forbidden", 403),
            ("misdirected_host", 421),
            ("not_found", 404),
            ("bad_request", 400),
            ("team_required", 400),
            ("playwright_version_unknown", 400),
            ("playwright_version_unsupported", 428),
            ("browser_not_allowed", 403),
            ("kind_not_allowed", 403),
            ("session_not_ready", 409),
            ("too_many_attachments", 409),
            ("session_ended", 410),
            ("payload_too_large", 413),
            ("headers_too_large", 431),
            ("queue_full", 429),
            ("user_limit", 429),
            ("rate_limited", 429),
            ("startup_failed", 502),
            ("upstream_unavailable", 502),
            ("queue_timeout", 503),
            ("egress_not_enforced", 503),
            ("unavailable", 503),
        ];
        assert_eq!(ErrorCode::ALL.len(), table.len());
        for (code, (name, status)) in ErrorCode::ALL.iter().zip(table) {
            assert_eq!(code.as_str(), *name);
            assert_eq!(code.status(), *status, "{name}");
            assert_eq!(serde_json::to_string(code).unwrap(), format!("\"{name}\""));
            let back: ErrorCode = serde_json::from_str(&format!("\"{name}\"")).unwrap();
            assert_eq!(back, *code);
        }
    }

    #[test]
    fn reply_body_shape() {
        let r = ErrorReply::bad_field("ttl.maxSeconds", "too long").with_retry_after(5);
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(
            v,
            json!({"code": "bad_request", "message": "too long", "details": {"field": "ttl.maxSeconds"}})
        );
        assert_eq!(r.status(), 400);
        assert_eq!(r.retry_after_seconds, Some(5));
        let plain = serde_json::to_value(ErrorReply::unauthorized()).unwrap();
        assert!(plain.get("details").is_none());
    }

    #[test]
    fn text_bodies_are_prefixed_once() {
        assert_eq!(
            ErrorReply::unauthorized().text(),
            format!("FastSteer: {UNAUTHORIZED_MESSAGE}")
        );
        let r = ErrorReply::new(ErrorCode::QueueFull, "FastSteer: queue full");
        assert_eq!(r.text(), "FastSteer: queue full");
    }

    #[test]
    fn conversions() {
        let r: ErrorReply = BackendError::NotFound.into();
        assert_eq!((r.code, r.status()), (ErrorCode::NotFound, 404));
        let r: ErrorReply = BackendError::Conflict.into();
        assert_eq!(r.code, ErrorCode::SessionNotReady);
        let r: ErrorReply = BackendError::Unavailable("cache not synced".into()).into();
        assert_eq!((r.code, r.status()), (ErrorCode::Unavailable, 503));
        let r: ErrorReply = BackendError::Forbidden("no".into()).into();
        assert_eq!(r.status(), 403);
        let r: ErrorReply = BackendError::Invalid("bad".into()).into();
        assert_eq!(r.status(), 400);
        let r: ErrorReply = StartFailure {
            reason: EndReason::ImagePull,
            message: "Back-off pulling image".into(),
        }
        .into();
        assert_eq!(r.status(), 502);
        assert_eq!(
            r.details.unwrap(),
            json!({"reason": "image_pull", "message": "Back-off pulling image"})
        );
        let r: ErrorReply = IdError::TeamName.into();
        assert_eq!(r.details.unwrap(), json!({"field": "team"}));
        let r = ErrorReply::team_required(&[TeamName::parse("web").unwrap()]);
        assert_eq!(r.details.unwrap(), json!({"teams": ["web"]}));
        let r = ErrorReply::session_ended(Some(EndReason::MaxTtl));
        assert_eq!(r.status(), 410);
        assert_eq!(r.message, "The session has ended (max_ttl).");
        let r = ErrorReply::payload_too_large(16384);
        assert_eq!(r.details.unwrap(), json!({"limit": 16384}));
    }

    #[test]
    fn admission_reasons() {
        assert_eq!(ErrorCode::QueueFull.admission_reason(), Some("queue_full"));
        assert_eq!(
            ErrorCode::PlaywrightVersionUnsupported.admission_reason(),
            Some("version_unsupported")
        );
        assert_eq!(ErrorCode::NotFound.admission_reason(), None);
    }
}

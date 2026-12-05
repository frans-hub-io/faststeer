//! `GET /api/v1/info`: supported versions for everyone authenticated; egress, pre-pull and limits
//! for callers with `settings:read`.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::State;
use chrono::{DateTime, Utc};
use faststeer_core::backend::EgressStatus;
use faststeer_core::model::BrowserName;
use franshub_auth::Auth;
use franshub_http::ApiResult;
use serde::Serialize;
use utoipa::ToSchema;

use crate::state::AppState;

/// What the installation offers.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Info {
    /// FastSteer version.
    pub version: String,
    /// Playwright versions.
    pub playwright: PlaywrightInfo,
    /// The CDP browser.
    pub cdp: CdpInfo,
    /// Live view availability.
    pub live_view: LiveViewInfo,
    /// Egress probe result (`settings:read`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub egress: Option<EgressInfo>,
    /// Pre-pull state per image (`settings:read`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prepull: Option<Vec<PrepullInfo>>,
    /// Request limits (`settings:read`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limits: Option<LimitsInfo>,
    /// Sign-in methods.
    pub auth: AuthInfo,
}

/// Supported Playwright versions.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PlaywrightInfo {
    /// Supported minors, ascending (`1.65`).
    pub supported: Vec<String>,
    /// Browsers of each minor.
    pub browsers: BTreeMap<String, Vec<String>>,
}

/// The CDP browser.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CdpInfo {
    /// Always `chromium`.
    pub browser: String,
    /// Chrome major version.
    pub version: String,
}

/// Live view availability per session kind.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LiveViewInfo {
    /// CDP sessions.
    pub cdp: bool,
    /// Playwright sessions (Chromium).
    pub playwright: bool,
}

/// Egress probe result.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EgressInfo {
    /// `unknown`, `enforced`, `notEnforced` or `skipped`.
    pub status: String,
    /// When the probe ran.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<DateTime<Utc>>,
    /// Targets the probe reached.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reachable: Option<Vec<String>>,
}

impl From<&EgressStatus> for EgressInfo {
    fn from(e: &EgressStatus) -> Self {
        let (status, checked_at, reachable) = match e {
            EgressStatus::Unknown => ("unknown", None, None),
            EgressStatus::Enforced { checked_at } => ("enforced", Some(*checked_at), None),
            EgressStatus::NotEnforced {
                checked_at,
                reachable,
            } => ("notEnforced", Some(*checked_at), Some(reachable.clone())),
            EgressStatus::Skipped => ("skipped", None, None),
        };
        Self {
            status: status.into(),
            checked_at,
            reachable,
        }
    }
}

/// Pre-pull state of one image.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PrepullInfo {
    /// Image key (`playwright-1.65`, `cdp-chromium`).
    pub key: String,
    /// Pulled on every desired node.
    pub ready: bool,
    /// Nodes where it is pulled.
    pub nodes_ready: u32,
    /// Nodes it should be on.
    pub nodes_desired: u32,
}

/// Request limits.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LimitsInfo {
    /// New sessions per second per replica.
    pub creates_per_second: u32,
    /// Burst of new sessions.
    pub creates_burst: u32,
    /// Failed session-token checks per minute and client before 429.
    pub token_failures_per_minute: u32,
    /// Largest list page.
    pub list_max: u32,
    /// Seconds a session may take to start.
    pub startup_timeout_seconds: u64,
}

/// Sign-in methods.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuthInfo {
    /// OIDC sign-in.
    pub oidc: bool,
    /// Managed API tokens.
    pub managed_tokens: bool,
    /// `/api/v1/audit` answers (PostgreSQL store).
    pub audit_query: bool,
}

/// The uniform API error body.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct ApiErrorBody {
    /// Error code (`unauthorized`, `forbidden`, ...).
    pub code: String,
    /// Message.
    pub message: String,
    /// Details, such as `{"field": "team"}`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

/// Builds the answer; `details` adds the `settings:read` parts.
pub fn info(s: &AppState, details: bool) -> Info {
    let browsers = s
        .images
        .browsers()
        .into_iter()
        .map(|(m, b)| {
            (
                m.to_string(),
                b.iter()
                    .map(|x| BrowserName::as_str(*x).to_string())
                    .collect(),
            )
        })
        .collect();
    let status = details.then(|| s.backend.status());
    let l = &s.cfg.limits;
    Info {
        version: crate::VERSION.into(),
        playwright: PlaywrightInfo {
            supported: s
                .images
                .supported_minors()
                .iter()
                .map(|m| m.to_string())
                .collect(),
            browsers,
        },
        cdp: CdpInfo {
            browser: BrowserName::Chromium.as_str().into(),
            version: s.images.resolve_cdp().version,
        },
        live_view: LiveViewInfo {
            cdp: true,
            playwright: s.cfg.playwright.live_view,
        },
        egress: status.as_ref().map(|st| EgressInfo::from(&st.egress)),
        prepull: status.as_ref().map(|st| {
            st.prepull
                .iter()
                .map(|p| PrepullInfo {
                    key: p.key.clone(),
                    ready: p.ready,
                    nodes_ready: p.nodes_ready,
                    nodes_desired: p.nodes_desired,
                })
                .collect()
        }),
        limits: details.then(|| LimitsInfo {
            creates_per_second: l.creates_per_second,
            creates_burst: l.creates_burst,
            token_failures_per_minute: l.token_failures_per_minute,
            list_max: l.list_max,
            startup_timeout_seconds: s.cfg.sessions.startup_timeout_seconds,
        }),
        auth: AuthInfo {
            oidc: s.platform.oidc().is_some(),
            managed_tokens: s.platform.tokens().is_some(),
            audit_query: false,
        },
    }
}

/// `GET /api/v1/info`.
#[utoipa::path(
    get,
    path = "/api/v1/info",
    tag = "info",
    responses(
        (status = 200, description = "Versions and features; egress, pre-pull and limits with settings:read", body = Info),
        (status = 401, description = "No valid credentials", body = ApiErrorBody),
    ),
    security(("bearer" = []))
)]
pub async fn get_info(State(s): State<AppState>, auth: Auth) -> ApiResult<Json<Info>> {
    let details = auth.principal.allowed(&s.perms.settings_read, None);
    Ok(Json(info(&s, details)))
}

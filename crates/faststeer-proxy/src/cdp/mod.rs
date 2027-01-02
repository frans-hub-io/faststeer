//! Raw CDP (`30-interfaces.md` §4.3, §4.6): the browser and page WebSockets terminated and
//! filtered frame by frame ([`proxy_ws`]), the `/json/*` discovery endpoints with every
//! WebSocket URL rewritten to the broker ([`proxy_json`]), the command filter ([`inspect`]) and
//! the readiness probe ([`browser_ready`]).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use faststeer_core::config::CdpConfig;
use faststeer_core::ids::{SessionId, TargetId};
use faststeer_core::limits;
use faststeer_core::policy::TeamPolicy;
use http::{Method, StatusCode};
use url::Url;

use crate::ProxyError;
use crate::budget::MessageBudget;
use crate::pod_http;

mod inspect;
mod json;
mod ws;

pub use inspect::{
    BLOCKED_CODE, ClientMessage, DOWNLOAD_DIR, DUPLICATE_KEY, LOCAL_HOST_REASON, NOT_A_COMMAND,
    POLICY_PREFIX, TOO_LARGE, Verdict, blocked_reply, check_client_message, check_url,
    download_path_allowed, inspect, is_pod_local, upload_path_allowed,
};
pub use json::{
    JsonEndpoint, RewriteError, decode_new_url, proxy_json, rewrite_discovery, rewrite_ws_url,
};
pub use ws::proxy_ws;
pub(crate) use ws::{UpstreamFailure, connect_upstream};

/// The CDP rules and limits of one session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CdpPolicy {
    /// `Target.createBrowserContext` may set `proxyServer` / `proxyBypassList`.
    pub allow_client_proxy: bool,
    /// Largest client-to-browser message in bytes (close 1009 above it).
    pub max_client_message: usize,
    /// Largest browser-to-client message in bytes (close 1009 above it).
    pub max_browser_message: usize,
    /// Client messages per second per connection; faster clients are delayed, never dropped.
    pub max_messages_per_second: u32,
}

impl Default for CdpPolicy {
    fn default() -> Self {
        Self {
            allow_client_proxy: false,
            max_client_message: limits::CDP_CLIENT_MESSAGE.default as usize,
            max_browser_message: limits::CDP_BROWSER_MESSAGE.default as usize,
            max_messages_per_second: limits::CDP_MESSAGE_RATE.default as u32,
        }
    }
}

impl CdpPolicy {
    /// The policy of a session from the `cdp` configuration and the session's team. Values are
    /// clamped into the limits of `20-requirements.md` §9.
    pub fn new(cfg: &CdpConfig, team: &TeamPolicy) -> Self {
        Self {
            allow_client_proxy: team.allow_client_proxy,
            max_client_message: limits::CDP_CLIENT_MESSAGE.clamp(cfg.max_client_message_bytes)
                as usize,
            max_browser_message: limits::CDP_BROWSER_MESSAGE.clamp(cfg.max_browser_message_bytes)
                as usize,
            max_messages_per_second: limits::CDP_MESSAGE_RATE.default as u32,
        }
    }
}

/// A CDP session pod as the proxies see it.
#[derive(Clone, Debug)]
pub struct CdpTarget {
    /// Pod IP and the DevTools port of the pod.
    pub addr: SocketAddr,
    /// What replaces `ws://<pod>` in discovery answers: see [`ws_base`].
    pub ws_base: Url,
    /// Filter rules and limits.
    pub policy: Arc<CdpPolicy>,
    /// Memory for messages of every session of this replica.
    pub budget: MessageBudget,
}

/// The WebSocket base of a session as clients reach it: `wss://<publicUrl host and path>/cdp/<id>`
/// (`ws://` for an `http` public URL), plus `/t/<token>` when the client authenticated with the
/// token in the path. Discovery answers get `<base>/devtools/...`.
pub fn ws_base(public_url: &Url, session: &SessionId, path_token: Option<&str>) -> Url {
    let mut u = public_url.clone();
    let scheme = if u.scheme() == "http" { "ws" } else { "wss" };
    let _ = u.set_scheme(scheme);
    u.set_query(None);
    u.set_fragment(None);
    let mut path = u.path().trim_end_matches('/').to_string();
    path.push_str("/cdp/");
    path.push_str(session.as_str());
    if let Some(t) = path_token {
        path.push_str("/t/");
        path.push_str(t);
    }
    u.set_path(&path);
    u
}

/// Which WebSocket of the browser a client attaches to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WsPath {
    /// The browser socket; the real path comes from the pod's `/json/version`.
    Browser,
    /// A page (target) socket.
    Page(TargetId),
}

/// Waits until the browser answers `GET /json/version` with a browser WebSocket URL, polling every
/// 200 ms, at most `timeout`.
pub async fn browser_ready(addr: SocketAddr, timeout: Duration) -> Result<(), ProxyError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last = ProxyError::Timeout(timeout.as_secs().max(1));
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return Err(last);
        }
        match browser_ws_path(addr, left.min(Duration::from_secs(2))).await {
            Ok(_) => return Ok(()),
            Err(e) => last = e,
        }
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        tokio::time::sleep(left.min(Duration::from_millis(200))).await;
    }
}

/// The path of the browser WebSocket (`/devtools/browser/<id>`) from the pod's `/json/version`.
pub(crate) async fn browser_ws_path(
    addr: SocketAddr,
    timeout: Duration,
) -> Result<String, ProxyError> {
    let r = pod_http::request(
        addr,
        Method::GET,
        "/json/version",
        json::MAX_VERSION_BODY,
        timeout,
    )
    .await?;
    if r.status != StatusCode::OK {
        return Err(ProxyError::Status(r.status.as_u16()));
    }
    let v: json::Entry<'_> = serde_json::from_slice(&r.body)
        .map_err(|_| ProxyError::BadResponse("/json/version is not valid JSON"))?;
    let url = v.ws_url().ok_or(ProxyError::BadResponse(
        "/json/version has no webSocketDebuggerUrl",
    ))?;
    let path = json::devtools_path(url).ok_or(ProxyError::BadResponse(
        "/json/version has an unexpected webSocketDebuggerUrl",
    ))?;
    if !path.starts_with("/devtools/browser/") {
        return Err(ProxyError::BadResponse(
            "/json/version has an unexpected webSocketDebuggerUrl",
        ));
    }
    Ok(path.to_string())
}

#[cfg(test)]
mod tests;

//! Callbacks from the proxies to the server (metrics, audit, attach and detach). Defined here so
//! `faststeer-proxy` (caller) and `faststeer-server` (implementer) build against one contract.

use std::net::IpAddr;
use std::time::Duration;

use crate::audit::{AttachAuth, AttachVia};
use crate::ids::{SessionId, TeamName};
use crate::metrics::proxy_kind;

/// What kind of proxied connection this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConnKind {
    /// Playwright pass-through.
    Playwright,
    /// CDP browser socket.
    CdpBrowser,
    /// CDP page socket.
    CdpPage,
    /// `/json/*` HTTP request.
    Json,
    /// Live-view screencast.
    LiveView,
}

impl ConnKind {
    /// The `kind` label of proxy metrics (`/json` requests count as `cdp_browser`).
    pub fn metric_label(self) -> &'static str {
        match self {
            ConnKind::Playwright => proxy_kind::PLAYWRIGHT,
            ConnKind::CdpBrowser | ConnKind::Json => proxy_kind::CDP_BROWSER,
            ConnKind::CdpPage => proxy_kind::CDP_PAGE,
            ConnKind::LiveView => proxy_kind::LIVE_VIEW,
        }
    }

    /// The `via` of attach and detach audit events; `None` for the live view (audited as
    /// `session.view.*`).
    pub fn attach_via(self) -> Option<AttachVia> {
        match self {
            ConnKind::Playwright => Some(AttachVia::Playwright),
            ConnKind::CdpBrowser => Some(AttachVia::CdpBrowser),
            ConnKind::CdpPage => Some(AttachVia::CdpPage),
            ConnKind::Json => Some(AttachVia::Json),
            ConnKind::LiveView => None,
        }
    }

    /// Whether the connection counts as a control connection (`attachments`, idle TTL).
    pub fn is_control(self) -> bool {
        matches!(
            self,
            ConnKind::Playwright | ConnKind::CdpBrowser | ConnKind::CdpPage
        )
    }
}

/// Who is on the other end of a proxied connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnInfo {
    /// Session.
    pub session: SessionId,
    /// Team of the session.
    pub team: TeamName,
    /// Principal name (owner, or the session id for token holders).
    pub principal: String,
    /// How the caller authenticated.
    pub auth: AttachAuth,
    /// Connection kind.
    pub kind: ConnKind,
    /// Client address.
    pub remote: IpAddr,
}

/// Byte counters of a finished connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConnStats {
    /// Bytes from the client to the browser.
    pub bytes_to_browser: u64,
    /// Bytes from the browser to the client.
    pub bytes_to_client: u64,
    /// How long the connection was open.
    pub duration: Duration,
}

/// Why a proxied connection closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseCause {
    /// The client closed it.
    ClientClosed,
    /// The browser closed it.
    UpstreamClosed,
    /// The upstream connection failed.
    UpstreamError,
    /// The session reached its max TTL.
    MaxTtl,
    /// The session was ended through the API or the reaper.
    SessionEnded,
    /// The replica is shutting down.
    Shutdown,
    /// The client broke the protocol or the policy (close 1008).
    PolicyViolation,
    /// A message exceeded its size limit (close 1009).
    MessageTooLarge,
    /// The broker had no room for a large message in time (close 1013).
    Busy,
}

impl CloseCause {
    /// Short name for logs and audit.
    pub fn as_str(self) -> &'static str {
        match self {
            CloseCause::ClientClosed => "client_closed",
            CloseCause::UpstreamClosed => "upstream_closed",
            CloseCause::UpstreamError => "upstream_error",
            CloseCause::MaxTtl => "max_ttl",
            CloseCause::SessionEnded => "session_ended",
            CloseCause::Shutdown => "shutdown",
            CloseCause::PolicyViolation => "policy_violation",
            CloseCause::MessageTooLarge => "message_too_large",
            CloseCause::Busy => "busy",
        }
    }

    /// The WebSocket close code the proxy sends to a CDP client, when it sends one.
    pub fn ws_close_code(self) -> Option<u16> {
        match self {
            CloseCause::Shutdown | CloseCause::MaxTtl | CloseCause::SessionEnded => Some(1001),
            CloseCause::PolicyViolation => Some(1008),
            CloseCause::MessageTooLarge => Some(1009),
            CloseCause::Busy => Some(1013),
            CloseCause::UpstreamError => Some(1011),
            CloseCause::ClientClosed | CloseCause::UpstreamClosed => None,
        }
    }
}

/// Callbacks the proxies make. Implementations must not block: spawn anything that talks to the
/// cluster (attach and detach patches).
pub trait ProxyHooks: Send + Sync + 'static {
    /// A connection opened (after both handshakes).
    fn on_open(&self, c: &ConnInfo);
    /// A connection closed.
    fn on_close(&self, c: &ConnInfo, stats: ConnStats, cause: CloseCause);
    /// A CDP command was blocked by policy.
    fn on_blocked(&self, c: &ConnInfo, method: &str, reason: &str);
    /// A navigation passed the URL policy.
    fn on_navigation(&self, c: &ConnInfo, url: &url::Url, via: &'static str);
    /// The pod refused the Playwright handshake with this status.
    fn on_upstream_rejected(&self, c: &ConnInfo, status: u16);
}

/// Hooks that do nothing (tests and tools).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopHooks;

impl ProxyHooks for NoopHooks {
    fn on_open(&self, _: &ConnInfo) {}
    fn on_close(&self, _: &ConnInfo, _: ConnStats, _: CloseCause) {}
    fn on_blocked(&self, _: &ConnInfo, _: &str, _: &str) {}
    fn on_navigation(&self, _: &ConnInfo, _: &url::Url, _: &'static str) {}
    fn on_upstream_rejected(&self, _: &ConnInfo, _: u16) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn kinds_and_causes() {
        assert_eq!(ConnKind::CdpPage.metric_label(), "cdp_page");
        assert_eq!(ConnKind::LiveView.metric_label(), "live_view");
        assert_eq!(ConnKind::Json.attach_via(), Some(AttachVia::Json));
        assert_eq!(ConnKind::LiveView.attach_via(), None);
        assert!(ConnKind::Playwright.is_control() && !ConnKind::Json.is_control());
        assert_eq!(CloseCause::Shutdown.ws_close_code(), Some(1001));
        assert_eq!(CloseCause::PolicyViolation.ws_close_code(), Some(1008));
        assert_eq!(CloseCause::MessageTooLarge.ws_close_code(), Some(1009));
        let h: Arc<dyn ProxyHooks> = Arc::new(NoopHooks);
        let c = ConnInfo {
            session: SessionId::generate(),
            team: TeamName::parse("web").unwrap(),
            principal: "alice@example.com".into(),
            auth: AttachAuth::Owner,
            kind: ConnKind::CdpBrowser,
            remote: "198.51.100.9".parse().unwrap(),
        };
        h.on_open(&c);
        h.on_close(&c, ConnStats::default(), CloseCause::ClientClosed);
    }
}

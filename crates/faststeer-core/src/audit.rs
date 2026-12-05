//! Audit actions and record details (`30-interfaces.md` §8). The server wraps an
//! [`AuditRecord`] into the platform `AuditEvent` (principal, roles, time) and sends it to stdout
//! (target `audit`), OTLP (`event.name = "faststeer.<action>"`) and, with PostgreSQL, the audit
//! store. Details never contain tokens, cookies, headers or full URLs.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use url::Url;

use crate::config::NavigationAudit;
use crate::ids::{SessionId, TeamName};
use crate::model::{EndReason, SessionSpec, truncate_utf8};

/// Tracing target of audit lines on stdout.
pub const TARGET: &str = "audit";
/// Prefix of the OTLP `event.name`.
pub const EVENT_NAME_PREFIX: &str = "faststeer.";

/// Audit action names.
pub mod action {
    /// Session created.
    pub const SESSION_CREATE: &str = "session.create";
    /// Request queued.
    pub const SESSION_QUEUE: &str = "session.queue";
    /// Pod Ready.
    pub const SESSION_START: &str = "session.start";
    /// Control connection opened.
    pub const SESSION_ATTACH: &str = "session.attach";
    /// Control connection closed.
    pub const SESSION_DETACH: &str = "session.detach";
    /// Live view opened.
    pub const SESSION_VIEW_START: &str = "session.view.start";
    /// Live view closed.
    pub const SESSION_VIEW_END: &str = "session.view.end";
    /// Token rotated.
    pub const SESSION_TOKEN_ROTATE: &str = "session.token.rotate";
    /// Session ended.
    pub const SESSION_END: &str = "session.end";
    /// Access denied.
    pub const SESSION_DENIED: &str = "session.denied";
    /// CDP command blocked.
    pub const CDP_BLOCKED: &str = "cdp.blocked";
    /// Navigation requested.
    pub const NAVIGATION_REQUESTED: &str = "navigation.requested";
    /// Playwright exposeNetwork used.
    pub const PLAYWRIGHT_EXPOSE_NETWORK: &str = "playwright.expose_network";

    /// Every action.
    pub const ALL: &[&str] = &[
        SESSION_CREATE,
        SESSION_QUEUE,
        SESSION_START,
        SESSION_ATTACH,
        SESSION_DETACH,
        SESSION_VIEW_START,
        SESSION_VIEW_END,
        SESSION_TOKEN_ROTATE,
        SESSION_END,
        SESSION_DENIED,
        CDP_BLOCKED,
        NAVIGATION_REQUESTED,
        PLAYWRIGHT_EXPOSE_NETWORK,
    ];
}

/// How a control connection reached the session (`via` of attach and detach).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AttachVia {
    /// Playwright pass-through.
    Playwright,
    /// CDP browser socket.
    CdpBrowser,
    /// CDP page socket.
    CdpPage,
    /// `/json/*` HTTP.
    Json,
}

impl AttachVia {
    /// Audit value.
    pub fn as_str(self) -> &'static str {
        match self {
            AttachVia::Playwright => "playwright",
            AttachVia::CdpBrowser => "cdp-browser",
            AttachVia::CdpPage => "cdp-page",
            AttachVia::Json => "json",
        }
    }
}

/// How the caller authenticated to the session (`auth` of attach).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AttachAuth {
    /// The owner with principal auth.
    Owner,
    /// Session token in a header.
    SessionToken,
    /// Session token in the path.
    PathToken,
}

impl AttachAuth {
    /// Audit value.
    pub fn as_str(self) -> &'static str {
        match self {
            AttachAuth::Owner => "owner",
            AttachAuth::SessionToken => "session-token",
            AttachAuth::PathToken => "path-token",
        }
    }
}

/// Why access was denied (`reason` of `session.denied`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DenyReason {
    /// Wrong or expired session token.
    BadToken,
    /// Principal is not the owner.
    NotOwner,
    /// Not allowed in the team.
    Team,
    /// Foreign `Origin`.
    Origin,
}

impl DenyReason {
    /// Audit value.
    pub fn as_str(self) -> &'static str {
        match self {
            DenyReason::BadToken => "bad-token",
            DenyReason::NotOwner => "not-owner",
            DenyReason::Team => "team",
            DenyReason::Origin => "origin",
        }
    }
}

/// Where a navigation came from (`via` of `navigation.requested`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NavigationVia {
    /// `Page.navigate`.
    PageNavigate,
    /// `Target.createTarget`.
    CreateTarget,
    /// `/json/new`.
    JsonNew,
}

impl NavigationVia {
    /// Audit value.
    pub fn as_str(self) -> &'static str {
        match self {
            NavigationVia::PageNavigate => "Page.navigate",
            NavigationVia::CreateTarget => "Target.createTarget",
            NavigationVia::JsonNew => "json/new",
        }
    }

    /// The `via` a proxy passes to [`crate::hooks::ProxyHooks::on_navigation`]: an
    /// [`NavigationVia::as_str`] value, or `/json/new` with the leading slash (S1-08). Proxies
    /// should pass `as_str()`.
    pub fn from_hook(via: &str) -> Option<Self> {
        match via {
            "Page.navigate" => Some(NavigationVia::PageNavigate),
            "Target.createTarget" => Some(NavigationVia::CreateTarget),
            "json/new" | "/json/new" => Some(NavigationVia::JsonNew),
            _ => None,
        }
    }
}

/// The URL as written to audit: the origin (`navigationAudit: origin`), origin and path
/// (`path`), or nothing (`off`). Never credentials, query or fragment.
pub fn reduce_url(url: &Url, mode: NavigationAudit) -> Option<String> {
    match mode {
        NavigationAudit::Off => None,
        NavigationAudit::Origin => Some(match url.origin() {
            o @ url::Origin::Tuple(..) => o.ascii_serialization(),
            url::Origin::Opaque(_) => format!("{}:", url.scheme()),
        }),
        NavigationAudit::Path => {
            let origin = reduce_url(url, NavigationAudit::Origin)?;
            let path = if url.cannot_be_a_base() {
                ""
            } else {
                url.path()
            };
            Some(format!("{origin}{}", truncate_utf8(path, 512)))
        }
    }
}

/// An audit record without the principal: action, scope (team) and detail.
#[derive(Clone, Debug, PartialEq)]
pub struct AuditRecord {
    /// Action name from [`action`].
    pub action: &'static str,
    /// Team, when known.
    pub team: Option<TeamName>,
    /// Session, when known.
    pub session: Option<SessionId>,
    /// Detail object (includes `sessionId` when the session is known).
    pub detail: Map<String, Value>,
}

impl AuditRecord {
    fn new(action: &'static str, team: Option<&TeamName>, session: Option<&SessionId>) -> Self {
        let mut detail = Map::new();
        if let Some(s) = session {
            detail.insert("sessionId".into(), json!(s));
        }
        Self {
            action,
            team: team.cloned(),
            session: session.cloned(),
            detail,
        }
    }

    fn with(mut self, k: &str, v: Value) -> Self {
        self.detail.insert(k.into(), v);
        self
    }

    /// The detail as a JSON value.
    pub fn detail_value(&self) -> Value {
        Value::Object(self.detail.clone())
    }

    /// The OTLP `event.name`: `faststeer.<action>`.
    pub fn event_name(&self) -> String {
        format!("{EVENT_NAME_PREFIX}{}", self.action)
    }

    /// `session.create`.
    pub fn session_create(spec: &SessionSpec, dropped_launch_options: &[&'static str]) -> Self {
        Self::new(action::SESSION_CREATE, Some(&spec.team), Some(&spec.id))
            .with("kind", json!(spec.kind))
            .with("browser", json!(spec.browser))
            .with("version", json!(spec.image.version))
            .with("image", json!(spec.image.image))
            .with(
                "ttl",
                json!({"idleSeconds": spec.ttl.idle.as_secs(), "maxSeconds": spec.ttl.max.as_secs()}),
            )
            .with("ref", json!(spec.client_ref))
            .with("labels", json!(spec.user_labels))
            .with("client", json!(spec.client))
            .with("implicit", json!(spec.implicit))
            .with("droppedLaunchOptions", json!(dropped_launch_options))
    }

    /// `session.queue`.
    pub fn session_queue(
        team: &TeamName,
        id: &SessionId,
        position: usize,
        queue_length: usize,
    ) -> Self {
        Self::new(action::SESSION_QUEUE, Some(team), Some(id))
            .with("position", json!(position))
            .with("queueLength", json!(queue_length))
    }

    /// `session.start`.
    pub fn session_start(
        team: &TeamName,
        id: &SessionId,
        pod: &str,
        node: Option<&str>,
        warm: bool,
        start_seconds: f64,
    ) -> Self {
        Self::new(action::SESSION_START, Some(team), Some(id))
            .with("pod", json!(pod))
            .with("node", json!(node))
            .with("warm", json!(warm))
            .with("startSeconds", json!(start_seconds))
    }

    /// `session.attach`.
    pub fn session_attach(
        team: &TeamName,
        id: &SessionId,
        via: AttachVia,
        auth: AttachAuth,
        replica: &str,
    ) -> Self {
        Self::new(action::SESSION_ATTACH, Some(team), Some(id))
            .with("via", json!(via.as_str()))
            .with("auth", json!(auth.as_str()))
            .with("replica", json!(replica))
    }

    /// `session.detach`.
    #[allow(clippy::too_many_arguments)]
    pub fn session_detach(
        team: &TeamName,
        id: &SessionId,
        via: AttachVia,
        auth: AttachAuth,
        replica: &str,
        bytes_in: u64,
        bytes_out: u64,
        seconds: f64,
    ) -> Self {
        Self::session_attach(team, id, via, auth, replica)
            .renamed(action::SESSION_DETACH)
            .with("bytesIn", json!(bytes_in))
            .with("bytesOut", json!(bytes_out))
            .with("seconds", json!(seconds))
    }

    fn renamed(mut self, action: &'static str) -> Self {
        self.action = action;
        self
    }

    /// `session.view.start`.
    pub fn view_start(team: &TeamName, id: &SessionId, viewer: &str) -> Self {
        Self::new(action::SESSION_VIEW_START, Some(team), Some(id)).with("viewer", json!(viewer))
    }

    /// `session.view.end`.
    pub fn view_end(team: &TeamName, id: &SessionId, viewer: &str, seconds: f64) -> Self {
        Self::new(action::SESSION_VIEW_END, Some(team), Some(id))
            .with("viewer", json!(viewer))
            .with("seconds", json!(seconds))
    }

    /// `session.token.rotate`.
    pub fn token_rotate(team: &TeamName, id: &SessionId) -> Self {
        Self::new(action::SESSION_TOKEN_ROTATE, Some(team), Some(id))
    }

    /// `session.end`.
    pub fn session_end(
        team: &TeamName,
        id: &SessionId,
        reason: EndReason,
        message: Option<&str>,
        ended_by: Option<&str>,
        duration_seconds: f64,
    ) -> Self {
        Self::new(action::SESSION_END, Some(team), Some(id))
            .with("reason", json!(reason))
            .with("message", json!(message))
            .with("endedBy", json!(ended_by))
            .with("durationSeconds", json!(duration_seconds))
    }

    /// `session.denied`; `session` is `None` for ids that do not exist.
    pub fn session_denied(
        team: Option<&TeamName>,
        session: Option<&SessionId>,
        route: &str,
        reason: DenyReason,
        remote: std::net::IpAddr,
    ) -> Self {
        Self::new(action::SESSION_DENIED, team, session)
            .with("route", json!(route))
            .with("reason", json!(reason.as_str()))
            .with("remote", json!(remote.to_string()))
    }

    /// `cdp.blocked`.
    pub fn cdp_blocked(team: &TeamName, id: &SessionId, method: &str, reason: &str) -> Self {
        Self::new(action::CDP_BLOCKED, Some(team), Some(id))
            .with("method", json!(truncate_utf8(method, 128)))
            .with("reason", json!(reason))
    }

    /// `navigation.requested`; `None` when `navigationAudit: off`.
    pub fn navigation(
        team: &TeamName,
        id: &SessionId,
        url: &Url,
        via: NavigationVia,
        mode: NavigationAudit,
    ) -> Option<Self> {
        let reduced = reduce_url(url, mode)?;
        Some(
            Self::new(action::NAVIGATION_REQUESTED, Some(team), Some(id))
                .with("url", json!(reduced))
                .with("via", json!(via.as_str())),
        )
    }

    /// `playwright.expose_network` (the value is the client's exposeNetwork list, at most 256
    /// bytes).
    pub fn expose_network(team: &TeamName, id: &SessionId, value: &str) -> Self {
        Self::new(action::PLAYWRIGHT_EXPOSE_NETWORK, Some(team), Some(id))
            .with("value", json!(truncate_utf8(value, 256)))
    }
}

/// Builds the stdout line `{"timestamp", "level": "INFO", "target": "audit", "fields": {...},
/// "session_id", "trace_id"}` for an event already serialized by the platform.
pub fn stdout_line(
    timestamp: chrono::DateTime<chrono::Utc>,
    event: Value,
    session: Option<&SessionId>,
    trace_id: Option<&str>,
) -> String {
    let mut m = BTreeMap::new();
    m.insert("timestamp", json!(crate::labels::format_time(timestamp)));
    m.insert("level", json!("INFO"));
    m.insert("target", json!(TARGET));
    m.insert("fields", event);
    m.insert("session_id", json!(session));
    m.insert("trace_id", json!(trace_id));
    serde_json::to_string(&m).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{ClientRef, ReplicaId, SessionToken};
    use crate::model::{BrowserName, Owner, ResolvedImage, Resources, SessionKind, Ttl};
    use std::time::Duration;

    fn spec(token: &SessionToken) -> SessionSpec {
        SessionSpec {
            id: SessionId::parse("k3vq7m2h5xw4n6p7r2t5y7z3ab").unwrap(),
            kind: SessionKind::Playwright,
            browser: BrowserName::Chromium,
            team: TeamName::parse("web").unwrap(),
            owner: Owner {
                name: "alice@example.com".into(),
                kind: "user".into(),
                subject: None,
            },
            image: ResolvedImage {
                key: "playwright-1.65".into(),
                image: "mcr.microsoft.com/playwright:v1.65.1-noble".into(),
                server_image: None,
                version: "1.65".into(),
                run_as_user: 1001,
                port: 3000,
                cdp_port: None,
                resources: Resources::default(),
                channels: vec![],
            },
            ttl: Ttl {
                idle: Duration::from_secs(300),
                max: Duration::from_secs(3600),
            },
            token_sha256: Some(token.sha256_hex()),
            client_ref: Some(ClientRef::parse("ci-1").unwrap()),
            user_labels: BTreeMap::new(),
            traceparent: None,
            client: Some("Playwright/1.65.1".into()),
            holder: ReplicaId {
                pod_name: "faststeer-0".into(),
                pod_uid: "u".into(),
            },
            implicit: true,
        }
    }

    #[test]
    fn create_record_has_documented_fields_and_no_secrets() {
        let token = SessionToken::generate();
        let s = spec(&token);
        let r = AuditRecord::session_create(&s, &["args", "other"]);
        assert_eq!(r.action, "session.create");
        assert_eq!(r.event_name(), "faststeer.session.create");
        let keys: Vec<_> = r.detail.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "sessionId",
                "kind",
                "browser",
                "version",
                "image",
                "ttl",
                "ref",
                "labels",
                "client",
                "implicit",
                "droppedLaunchOptions"
            ]
        );
        let text = r.detail_value().to_string();
        assert!(!text.contains(token.expose()));
        assert!(!text.contains(&token.sha256_hex()));
        assert_eq!(
            r.detail["ttl"],
            json!({"idleSeconds": 300, "maxSeconds": 3600})
        );
        assert_eq!(r.detail["droppedLaunchOptions"], json!(["args", "other"]));
    }

    #[test]
    fn other_records() {
        let team = TeamName::parse("web").unwrap();
        let id = SessionId::parse("k3vq7m2h5xw4n6p7r2t5y7z3ab").unwrap();
        let d = AuditRecord::session_detach(
            &team,
            &id,
            AttachVia::CdpPage,
            AttachAuth::PathToken,
            "faststeer-0",
            10,
            20,
            1.5,
        );
        assert_eq!(d.action, "session.detach");
        assert_eq!(d.detail["via"], "cdp-page");
        assert_eq!(d.detail["auth"], "path-token");
        assert_eq!(d.detail["bytesOut"], 20);
        let e = AuditRecord::session_end(
            &team,
            &id,
            EndReason::IdleTimeout,
            None,
            Some("alice@example.com"),
            12.0,
        );
        assert_eq!(e.detail["reason"], "idle_timeout");
        let denied = AuditRecord::session_denied(
            None,
            None,
            "/cdp/:id/json/version",
            DenyReason::BadToken,
            "198.51.100.9".parse().unwrap(),
        );
        assert!(!denied.detail.contains_key("sessionId"));
        assert_eq!(denied.detail["reason"], "bad-token");
        assert_eq!(
            AuditRecord::cdp_blocked(
                &team,
                &id,
                "Target.exposeDevToolsProtocol",
                "blocked method"
            )
            .action,
            "cdp.blocked"
        );
        let u: Url = "https://user:pw@example.com:8443/a/b?token=x#frag"
            .parse()
            .unwrap();
        let n = AuditRecord::navigation(
            &team,
            &id,
            &u,
            NavigationVia::PageNavigate,
            NavigationAudit::Origin,
        )
        .unwrap();
        assert_eq!(n.detail["url"], "https://example.com:8443");
        assert_eq!(n.detail["via"], "Page.navigate");
        assert!(
            AuditRecord::navigation(&team, &id, &u, NavigationVia::JsonNew, NavigationAudit::Off)
                .is_none()
        );
        assert_eq!(
            reduce_url(&u, NavigationAudit::Path).unwrap(),
            "https://example.com:8443/a/b"
        );
        let blank: Url = "about:blank".parse().unwrap();
        assert_eq!(reduce_url(&blank, NavigationAudit::Path).unwrap(), "about:");
        assert_eq!(action::ALL.len(), 13);
        for a in action::ALL {
            assert!(a.contains('.'));
        }
    }

    #[test]
    fn stdout_shape() {
        let at = chrono::DateTime::parse_from_rfc3339("2026-12-04T10:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let id = SessionId::parse("k3vq7m2h5xw4n6p7r2t5y7z3ab").unwrap();
        let line = stdout_line(at, json!({"action": "session.end"}), Some(&id), None);
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["target"], "audit");
        assert_eq!(v["level"], "INFO");
        assert_eq!(v["fields"]["action"], "session.end");
        assert_eq!(v["session_id"], "k3vq7m2h5xw4n6p7r2t5y7z3ab");
        assert_eq!(v["trace_id"], Value::Null);
        assert_eq!(v["timestamp"], "2026-12-04T10:00:00Z");
    }
}

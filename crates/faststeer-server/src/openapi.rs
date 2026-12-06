//! The OpenAPI document (`faststeer openapi`, `GET /api/openapi.json`).

use std::collections::BTreeMap;

use utoipa::openapi::security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi, ToSchema};

use crate::info::{
    ApiErrorBody, AuthInfo, CdpInfo, EgressInfo, Info, LimitsInfo, LiveViewInfo, PlaywrightInfo,
    PrepullInfo,
};

struct Bearer;

impl Modify for Bearer {
    fn modify(&self, doc: &mut utoipa::openapi::OpenApi) {
        let c = doc.components.get_or_insert_with(Default::default);
        c.add_security_scheme(
            "bearer",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .description(Some(
                        "A static token, a managed API token or an OIDC access token",
                    ))
                    .build(),
            ),
        );
        c.add_security_scheme(
            "sessionToken",
            SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::with_description(
                crate::session_auth::SESSION_TOKEN_HEADER,
                "The session token (fss_...) of one session; also accepted as Authorization: Bearer or in the path /cdp/{id}/t/{token}/",
            ))),
        );
    }
}

/// `GET /playwright`: Playwright `browserType.connect` endpoint.
#[utoipa::path(
    get,
    path = "/playwright",
    tag = "playwright",
    description = "WebSocket endpoint for Playwright's browserType.connect. Starts a fresh browser session for the connection and ends it when the connection closes. The Playwright version comes from the client's User-Agent. Team: X-FastSteer-Team header or team query parameter; ref: X-FastSteer-Ref or ref; labels: X-FastSteer-Label key=value (repeatable); max TTL: X-FastSteer-Max-Seconds. Refusals before the upgrade are text/plain bodies starting with `FastSteer:`.",
    responses(
        (status = 101, description = "Switching protocols: the connection is proxied to the browser"),
        (status = 400, description = "Not a WebSocket request, unreadable Playwright version, invalid header or launch options", body = String, content_type = "text/plain"),
        (status = 401, description = "No valid Authorization header", body = String, content_type = "text/plain"),
        (status = 403, description = "No sessions:create in the team, browser not allowed, exposeNetwork not allowed", body = String, content_type = "text/plain"),
        (status = 428, description = "Playwright version not supported; the body lists the supported versions", body = String, content_type = "text/plain"),
        (status = 429, description = "The team is at its session limit", body = String, content_type = "text/plain"),
        (status = 502, description = "The browser failed to start or refused the connection", body = String, content_type = "text/plain"),
        (status = 503, description = "Shutting down, no cluster capacity, or egress not enforced", body = String, content_type = "text/plain"),
    ),
    security(("bearer" = []))
)]
pub fn playwright_doc() {}

/// `GET /playwright/{minor}`: the same with the Playwright version in the path.
#[utoipa::path(
    get,
    path = "/playwright/{minor}",
    tag = "playwright",
    description = "As /playwright, with the Playwright version in the path; it must match the client's User-Agent when that names a Playwright version.",
    params(("minor" = String, Path, description = "Playwright major.minor, such as 1.65")),
    responses(
        (status = 101, description = "Switching protocols: the connection is proxied to the browser"),
        (status = 400, description = "Invalid version, or it differs from the User-Agent", body = String, content_type = "text/plain"),
        (status = 401, description = "No valid Authorization header", body = String, content_type = "text/plain"),
        (status = 428, description = "Playwright version not supported", body = String, content_type = "text/plain"),
    ),
    security(("bearer" = []))
)]
pub fn playwright_minor_doc() {}

/// `POST /api/v1/sessions`.
#[utoipa::path(
    post,
    path = "/api/v1/sessions",
    tag = "sessions",
    description = "Creates an explicit CDP session and returns its session token once. With wait (default true) the answer comes when the browser is ready (201); with wait false it comes at once (202, state queued) and the session starts in the background. The request waits in the team's queue when the team is at its limit, at most the team's queue.maxWaitSeconds or waitSeconds.",
    request_body(content = CreateSessionDoc, description = "At most 16384 bytes", content_type = "application/json"),
    params(("traceparent" = Option<String>, Header, description = "W3C trace context stored on the session")),
    responses(
        (status = 201, description = "Ready", body = CreatedSessionDoc),
        (status = 202, description = "Accepted (wait false)", body = CreatedSessionDoc),
        (status = 400, description = "Invalid field (details.field), or team_required (details.teams)", body = ApiErrorBody),
        (status = 401, description = "No valid credentials", body = ApiErrorBody),
        (status = 403, description = "No sessions:create in the team, kind_not_allowed, browser_not_allowed", body = ApiErrorBody),
        (status = 413, description = "Body above the limit (details.limit in bytes)", body = ApiErrorBody),
        (status = 429, description = "queue_full, user_limit or rate_limited, with Retry-After", body = ApiErrorBody),
        (status = 502, description = "startup_failed (details.reason, details.message)", body = ApiErrorBody),
        (status = 503, description = "queue_timeout, egress_not_enforced or unavailable", body = ApiErrorBody),
    ),
    security(("bearer" = []))
)]
pub fn create_session_doc() {}

/// `GET /api/v1/sessions`.
#[utoipa::path(
    get,
    path = "/api/v1/sessions",
    tag = "sessions",
    description = "Sessions of the teams where the caller has sessions:read, newest first. Sessions waiting in a queue are not listed.",
    params(
        ("team" = Option<String>, Query, description = "Only this team (403 without sessions:read there)"),
        ("owner" = Option<String>, Query, description = "me: only the caller's sessions"),
        ("state" = Option<String>, Query, description = "starting, ready, ending (ended with ended=true)"),
        ("kind" = Option<String>, Query, description = "playwright or cdp"),
        ("limit" = Option<u32>, Query, description = "Page size, default 50, clamped to 1..limits.listMax (at most 200)"),
        ("after" = Option<String>, Query, description = "The next value of the previous page"),
        ("ended" = Option<bool>, Query, description = "true: recently ended sessions seen by this replica"),
        ("ref" = Option<String>, Query, description = "Only sessions with this client ref (exact match)"),
    ),
    responses(
        (status = 200, description = "A page of sessions", body = SessionListDoc),
        (status = 400, description = "Invalid query parameter (details.field)", body = ApiErrorBody),
        (status = 401, description = "No valid credentials", body = ApiErrorBody),
        (status = 403, description = "No sessions:read in the team or in any team", body = ApiErrorBody),
    ),
    security(("bearer" = []))
)]
pub fn list_sessions_doc() {}

/// `GET /api/v1/sessions/{id}`.
#[utoipa::path(
    get,
    path = "/api/v1/sessions/{id}",
    tag = "sessions",
    description = "One session, for its owner, a holder of its session token, or a member of its team with sessions:read. A session token failure is always the same 401; a session the caller may not see is 404.",
    params(("id" = String, Path, description = "Session id")),
    responses(
        (status = 200, description = "The session", body = SessionViewDoc),
        (status = 401, description = "No valid credentials or session token", body = ApiErrorBody),
        (status = 404, description = "No such session visible to the caller", body = ApiErrorBody),
        (status = 429, description = "Too many failed session token checks, with Retry-After", body = ApiErrorBody),
    ),
    security(("bearer" = []), ("sessionToken" = []))
)]
pub fn get_session_doc() {}

/// `DELETE /api/v1/sessions/{id}`.
#[utoipa::path(
    delete,
    path = "/api/v1/sessions/{id}",
    tag = "sessions",
    description = "Ends a session: its owner, a holder of its session token, or a member of its team with sessions:end.",
    params(("id" = String, Path, description = "Session id")),
    responses(
        (status = 202, description = "Ending"),
        (status = 204, description = "Already ended"),
        (status = 401, description = "No valid credentials or session token", body = ApiErrorBody),
        (status = 403, description = "Visible but not allowed", body = ApiErrorBody),
        (status = 404, description = "No such session visible to the caller", body = ApiErrorBody),
    ),
    security(("bearer" = []), ("sessionToken" = []))
)]
pub fn delete_session_doc() {}

/// `POST /api/v1/sessions/{id}/token`.
#[utoipa::path(
    post,
    path = "/api/v1/sessions/{id}/token",
    tag = "sessions",
    description = "Issues a new session token; the old one stops working and every connection opened with it is closed. Only for the session's owner: neither token holders nor team members with sessions:end, who may end the session instead.",
    params(("id" = String, Path, description = "Session id")),
    responses(
        (status = 200, description = "The new token and its URLs", body = TokenRotatedDoc),
        (status = 400, description = "The session has no token (implicit session)", body = ApiErrorBody),
        (status = 401, description = "No valid credentials", body = ApiErrorBody),
        (status = 403, description = "Visible but not the owner (session tokens and team members cannot rotate)", body = ApiErrorBody),
        (status = 404, description = "No such session visible to the caller", body = ApiErrorBody),
    ),
    security(("bearer" = []))
)]
pub fn rotate_token_doc() {}

/// `GET /api/v1/teams`.
#[utoipa::path(
    get,
    path = "/api/v1/teams",
    tag = "sessions",
    description = "Usage and policy of the teams where the caller may read or create sessions. queued counts requests waiting on this replica.",
    responses(
        (status = 200, description = "Teams", body = TeamListDoc),
        (status = 401, description = "No valid credentials", body = ApiErrorBody),
    ),
    security(("bearer" = []))
)]
pub fn teams_doc() {}

/// `GET /cdp`.
#[utoipa::path(
    get,
    path = "/cdp",
    tag = "cdp",
    description = "WebSocket endpoint for an implicit CDP session (Puppeteer browserWSEndpoint, Playwright connectOverCDP): starts a fresh Chromium for the connection, proxies its browser socket and ends the session when the connection closes. Authorization header only. Team: X-FastSteer-Team or team; ref: X-FastSteer-Ref or ref; labels: X-FastSteer-Label; max TTL: X-FastSteer-Max-Seconds. Refusals before the upgrade are text/plain bodies starting with `FastSteer:`.",
    responses(
        (status = 101, description = "Switching protocols: the connection is proxied to the browser"),
        (status = 400, description = "Not a WebSocket request, invalid header", body = String, content_type = "text/plain"),
        (status = 401, description = "No valid Authorization header", body = String, content_type = "text/plain"),
        (status = 403, description = "No sessions:create in the team, kind not allowed, foreign Origin", body = String, content_type = "text/plain"),
        (status = 429, description = "queue_full, user_limit or rate_limited", body = String, content_type = "text/plain"),
        (status = 502, description = "The browser failed to start", body = String, content_type = "text/plain"),
        (status = 503, description = "queue_timeout, shutting down, egress not enforced", body = String, content_type = "text/plain"),
    ),
    security(("bearer" = []))
)]
pub fn cdp_implicit_doc() {}

/// `GET /cdp/{id}/json/version`.
#[utoipa::path(
    get,
    path = "/cdp/{id}/json/version",
    tag = "cdp",
    description = "DevTools /json/version of an explicit CDP session, with webSocketDebuggerUrl rewritten to the broker. The same works for /json/list, /json, PUT /json/new?<url>, /json/activate/{target} and /json/close/{target} (/json/protocol answers 404), and under /cdp/{id}/t/{token}/ with the session token in the path. Authentication: the session token (X-FastSteer-Session-Token or Authorization: Bearer fss_...) or the owner's Authorization. Every session token failure is the same 401.",
    params(("id" = String, Path, description = "Session id")),
    responses(
        (status = 200, description = "The browser's answer, URLs rewritten"),
        (status = 401, description = "No valid session token or credentials", body = String, content_type = "text/plain"),
        (status = 403, description = "Visible but not the owner, or a foreign Origin", body = String, content_type = "text/plain"),
        (status = 404, description = "No such session visible to the caller, or no such endpoint", body = String, content_type = "text/plain"),
        (status = 409, description = "Not ready yet", body = String, content_type = "text/plain"),
        (status = 410, description = "Ended", body = String, content_type = "text/plain"),
        (status = 429, description = "Too many failed session token checks", body = String, content_type = "text/plain"),
    ),
    security(("sessionToken" = []), ("bearer" = []))
)]
pub fn cdp_json_doc() {}

/// `GET /cdp/{id}/devtools/browser`.
#[utoipa::path(
    get,
    path = "/cdp/{id}/devtools/browser",
    tag = "cdp",
    description = "WebSocket to the browser of an explicit CDP session; /cdp/{id}/devtools/page/{target} for a page, and the same under /cdp/{id}/t/{token}/. Client messages pass the FastSteer CDP filter. At most cdp.maxControlConnections connections per session.",
    params(("id" = String, Path, description = "Session id")),
    responses(
        (status = 101, description = "Switching protocols"),
        (status = 401, description = "No valid session token or credentials", body = String, content_type = "text/plain"),
        (status = 403, description = "Visible but not the owner, or a foreign Origin", body = String, content_type = "text/plain"),
        (status = 404, description = "No such session visible to the caller", body = String, content_type = "text/plain"),
        (status = 409, description = "Not ready yet, or too many control connections", body = String, content_type = "text/plain"),
        (status = 410, description = "Ended", body = String, content_type = "text/plain"),
    ),
    security(("sessionToken" = []), ("bearer" = []))
)]
pub fn cdp_browser_doc() {}

/// `GET /api/v1/sessions/{id}/events`.
#[utoipa::path(
    get,
    path = "/api/v1/sessions/{id}/events",
    tag = "sessions",
    description = "Audit events of one session recorded by the replica that answers, oldest first, at most 100 (live sessions and sessions recently ended there). Allowed like reading the session (owner, session token, sessions:read in the team). session.denied records are not listed; callers other than the owner see navigation URLs reduced to their origin, and session-token holders do not see the pod and node names (detail.pod, detail.node of session.start).",
    params(("id" = String, Path, description = "Session id")),
    responses(
        (status = 200, description = "Events", body = SessionEventListDoc),
        (status = 401, description = "No valid credentials or session token", body = ApiErrorBody),
        (status = 404, description = "No such session visible to the caller", body = ApiErrorBody),
        (status = 429, description = "Too many failed session token checks, with Retry-After", body = ApiErrorBody),
    ),
    security(("bearer" = []), ("sessionToken" = []))
)]
pub fn session_events_doc() {}

/// `GET /api/v1/sessions/{id}/screencast`.
#[utoipa::path(
    get,
    path = "/api/v1/sessions/{id}/screencast",
    tag = "live view",
    description = "WebSocket with the read-only live view of a Chromium session: its owner, or a member of its team with sessions:watch (session tokens cannot watch). Sign-in cookie (with Origin) or bearer token. Refused on the handshake: foreign Host 421, foreign Origin or a cookie without Origin 403, no valid credentials 401, shutting down 503. Refused after the upgrade (an LiveViewError message, then a close code, because a browser cannot read the handshake status): not allowed to watch 4403, no such session visible 4404, viewer limit 4429 (reason viewer_limit; liveView.maxViewersPerSession per session and liveView.maxViewersPerUser per user are counted by each broker replica on its own, so with R replicas a session can have up to R times as many viewers), no live view for the session 4409 (reason `live view not available for this session`) or not ready yet 4409 (reason session_not_ready), browser unreachable 1011. A request that is not a WebSocket upgrade gets these as JSON (403, 404, 429, 400). Server messages are JSON text frames: LiveViewTargets, LiveViewFrame (followed by one binary frame with the JPEG), LiveViewEnded (then close 1000), LiveViewError. The only client message is LiveViewSelect (at most 1024 bytes); anything else closes the socket with 1008, a larger message with 1009, and nothing of it reaches the browser. Frames come at most liveView.maxFps per second at most liveView.maxWidth x liveView.maxHeight; a slow viewer gets the newest frames (2 buffered, older ones dropped). Viewers of the same page of a session on the same replica share one screencast of the browser. Viewers other than the owner get URLs reduced to their origin and empty page titles. Opening and closing are audited (session.view.start, session.view.end).",
    params(("id" = String, Path, description = "Session id")),
    responses(
        (status = 101, description = "Switching protocols"),
        (status = 400, description = "Not a WebSocket request", body = ApiErrorBody),
        (status = 401, description = "No valid credentials", body = ApiErrorBody),
        (status = 403, description = "Foreign Origin or a cookie without Origin; without an upgrade also a session token or not allowed to watch", body = ApiErrorBody),
        (status = 404, description = "Without an upgrade: no such session visible to the caller", body = ApiErrorBody),
        (status = 429, description = "Too many failed session token checks; without an upgrade also the viewer limits (rate_limited per session with Retry-After, user_limit per user)", body = ApiErrorBody),
        (status = 503, description = "Shutting down", body = ApiErrorBody),
    ),
    security(("bearer" = []))
)]
pub fn screencast_doc() {}

/// `GET /api/v1/audit`.
#[utoipa::path(
    get,
    path = "/api/v1/audit",
    tag = "audit",
    description = "Audit query (audit:read). It needs the PostgreSQL platform store, which this version does not offer: every authenticated request answers 404 not_found, and Info.auth.auditQuery is false. Audit events go to the log output (target audit) and OTLP.",
    responses(
        (status = 401, description = "No valid credentials", body = ApiErrorBody),
        (status = 404, description = "No queryable audit store", body = ApiErrorBody),
    ),
    security(("bearer" = []))
)]
pub fn audit_doc() {}

/// `GET /r/{ref}`.
#[utoipa::path(
    get,
    path = "/r/{ref}",
    tag = "sessions",
    description = "Link by client ref (X-FastSteer-Ref), for test reports: redirects to the page of the newest session with this ref in the caller's teams with sessions:read (live or recently ended on the answering replica), otherwise to the session list filtered by the ref. A caller that is not signed in goes to the list page, which asks for a sign-in.",
    params(("ref" = String, Path, description = "Client ref: 1-64 of A-Z, a-z, 0-9, '.', '_', '-'")),
    responses(
        (status = 302, description = "Location: <publicUrl>/sessions/<id> or <publicUrl>/sessions?ref=<ref>"),
        (status = 400, description = "Invalid ref", body = ApiErrorBody),
    ),
    security((), ("bearer" = []))
)]
pub fn by_ref_doc() {}

/// `POST /mcp`.
#[utoipa::path(
    post,
    path = "/mcp",
    tag = "mcp",
    description = "Model Context Protocol endpoint (Streamable HTTP, stateless, JSON answers). Tools: list_browsers {}, create_session {team?, ttlSeconds?, ref?, labels?} -> {sessionId, cdpWebSocketUrl, viewUrl, expiresAt}, list_sessions {team?, mine?, limit? (1-50)} -> {items: [SessionView]}, get_session {sessionId} -> SessionView, end_session {sessionId} -> {ended: true}. Each tool is allowed like its REST route. A refused call is a JSON-RPC error whose data.code is the API error code. Origin must be absent or an allowed origin (403); body at most 262144 bytes (413). GET /mcp is part of Streamable HTTP and has no server stream in stateless mode.",
    request_body(content = String, description = "A JSON-RPC message", content_type = "application/json"),
    responses(
        (status = 200, description = "JSON-RPC answer"),
        (status = 202, description = "Notification accepted"),
        (status = 401, description = "No valid credentials", body = ApiErrorBody),
        (status = 403, description = "Foreign Origin", body = ApiErrorBody),
        (status = 413, description = "Body over 262144 bytes"),
    ),
    security(("bearer" = []))
)]
pub fn mcp_doc() {}

/// A platform audit event.
#[derive(ToSchema)]
#[schema(as = AuditEvent)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct AuditEventDoc {
    /// Event number on the answering replica (increasing).
    id: i64,
    /// When.
    at: String,
    /// Who: principal name, or the session id for session tokens.
    principal: String,
    /// `user`, `token`, `apiToken`, `sessionToken`, `system` or `none`.
    principal_kind: Option<String>,
    /// Role names, comma-separated.
    roles: String,
    /// Team.
    scope: Option<String>,
    /// `session.create`, `session.attach`, `session.view.start`, `session.end`, ...
    action: String,
    /// Action details (never tokens, cookies, headers or full URLs).
    #[schema(value_type = Object)]
    detail: serde_json::Value,
}

/// Events of a session.
#[derive(ToSchema)]
#[schema(as = SessionEventList)]
#[allow(dead_code)]
pub struct SessionEventListDoc {
    /// Events, oldest first.
    items: Vec<AuditEventDoc>,
}

/// A page target in the live view.
#[derive(ToSchema)]
#[schema(as = LiveViewTarget)]
#[allow(dead_code)]
pub struct LiveViewTargetDoc {
    /// CDP target id.
    id: String,
    /// URL; only its origin unless the viewer owns the session.
    url: String,
    /// Page title; empty unless the viewer owns the session (titles carry what paths carry).
    title: String,
    /// Always `page`.
    #[serde(rename = "type")]
    kind: String,
}

/// Live view server message: the page targets (sent at once and on every change).
#[derive(ToSchema)]
#[schema(as = LiveViewTargets)]
#[allow(dead_code)]
pub struct LiveViewTargetsDoc {
    /// `targets`.
    #[serde(rename = "type")]
    kind: String,
    /// Targets.
    items: Vec<LiveViewTargetDoc>,
}

/// Live view server message: one frame follows as a binary message (JPEG).
#[derive(ToSchema)]
#[schema(as = LiveViewFrame)]
#[allow(dead_code)]
pub struct LiveViewFrameDoc {
    /// `frame`.
    #[serde(rename = "type")]
    kind: String,
    /// The target shown.
    target: String,
    /// Device width in CSS pixels.
    width: u32,
    /// Device height in CSS pixels.
    height: u32,
    /// When the broker received the frame (RFC 3339).
    at: String,
}

/// Live view server message: the session ended; the socket closes with 1000.
#[derive(ToSchema)]
#[schema(as = LiveViewEnded)]
#[allow(dead_code)]
pub struct LiveViewEndedDoc {
    /// `ended`.
    #[serde(rename = "type")]
    kind: String,
    /// End reason (`client_closed`, `idle_timeout`, ...).
    reason: String,
}

/// Live view server message: the live view cannot run; the socket closes right after (4403 not
/// allowed, 4404 no such session, 4429 viewer limit, 4409 no live view or not ready yet, 1011
/// browser not reachable).
#[derive(ToSchema)]
#[schema(as = LiveViewError)]
#[allow(dead_code)]
pub struct LiveViewErrorDoc {
    /// `error`.
    #[serde(rename = "type")]
    kind: String,
    /// API error code (`forbidden`, `not_found`, `rate_limited`, `user_limit`, `bad_request` for no live view, `session_not_ready`, `upstream_unavailable`).
    code: String,
    /// Message (`live view not available for this session`, ...).
    message: String,
}

/// Live view client message: show another page target.
#[derive(ToSchema)]
#[schema(as = LiveViewSelect)]
#[allow(dead_code)]
pub struct LiveViewSelectDoc {
    /// `select`.
    #[serde(rename = "type")]
    kind: String,
    /// A target id from the last LiveViewTargets.
    target: String,
}

/// `CreateSession`.
#[derive(ToSchema)]
#[schema(as = CreateSession)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct CreateSessionDoc {
    /// `cdp` (default; the API creates CDP sessions only).
    kind: Option<String>,
    /// Team; required when the caller may create in several.
    team: Option<String>,
    /// `chromium` (default).
    browser: Option<String>,
    /// Requested TTLs, at most the team's maximums.
    ttl: Option<TtlDoc>,
    /// Client ref: 1-64 of A-Z, a-z, 0-9, `.`, `_`, `-`.
    #[serde(rename = "ref")]
    client_ref: Option<String>,
    /// Labels; keys from the team's userLabels.
    labels: Option<BTreeMap<String, String>>,
    /// Wait until ready (default true).
    wait: Option<bool>,
    /// Longest wait for a free slot, 1-600 seconds, at most the team's queue.maxWaitSeconds.
    wait_seconds: Option<u64>,
}

/// TTLs in seconds.
#[derive(ToSchema)]
#[schema(as = Ttl)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct TtlDoc {
    /// Idle TTL (CDP sessions: time without an attached connection).
    idle_seconds: Option<u64>,
    /// Max TTL.
    max_seconds: Option<u64>,
}

/// The owner of a session.
#[derive(ToSchema)]
#[schema(as = Owner)]
#[allow(dead_code)]
pub struct OwnerDoc {
    /// Principal name.
    name: String,
    /// `user`, `token` or `apiToken`.
    kind: String,
}

/// Links of a session.
#[derive(ToSchema)]
#[schema(as = SessionLinks)]
#[allow(dead_code)]
pub struct LinksDoc {
    /// The session page.
    #[serde(rename = "self")]
    self_: String,
}

/// A session.
#[derive(ToSchema)]
#[schema(as = SessionView)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct SessionViewDoc {
    /// Session id (26 characters of a-z and 2-7).
    id: String,
    /// `playwright` or `cdp`.
    kind: String,
    /// `chromium`, `firefox` or `webkit`.
    browser: String,
    /// Team.
    team: String,
    /// Owner.
    owner: OwnerDoc,
    /// `queued`, `starting`, `ready`, `ending` or `ended`.
    state: String,
    /// Playwright minor or Chrome major.
    version: String,
    /// Image reference.
    image: String,
    /// The client's User-Agent, sanitized.
    client: Option<String>,
    /// Client ref.
    #[serde(rename = "ref")]
    client_ref: Option<String>,
    /// Labels.
    labels: BTreeMap<String, String>,
    /// Creation time.
    created_at: String,
    /// Ready time.
    ready_at: Option<String>,
    /// End time.
    ended_at: Option<String>,
    /// TTLs.
    ttl: TtlDoc,
    /// createdAt + ttl.maxSeconds.
    expires_at: String,
    /// Open control connections.
    attached: u32,
    /// Since when nothing is attached.
    idle_since: Option<String>,
    /// End reason.
    end_reason: Option<String>,
    /// End message from the pod status.
    end_message: Option<String>,
    /// A live view is available.
    live_view: bool,
    /// Links.
    links: LinksDoc,
}

/// URLs of a CDP session; the first two carry the session token.
#[derive(ToSchema)]
#[schema(as = SessionUrls)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct SessionUrlsDoc {
    /// Browser WebSocket with the token in the path.
    cdp_web_socket: String,
    /// DevTools HTTP base with the token in the path.
    cdp_http: String,
    /// Browser WebSocket for clients that send the token in a header.
    cdp_web_socket_header_auth: String,
    /// The session page.
    view: String,
}

/// A created session with its session token (shown once).
#[derive(ToSchema)]
#[schema(as = CreatedSession)]
#[allow(dead_code)]
pub struct CreatedSessionDoc {
    /// The session.
    session: SessionViewDoc,
    /// The session token (`fss_` and 43 characters).
    token: String,
    /// URLs.
    urls: SessionUrlsDoc,
}

/// A new session token.
#[derive(ToSchema)]
#[schema(as = TokenRotated)]
#[allow(dead_code)]
pub struct TokenRotatedDoc {
    /// The new session token.
    token: String,
    /// URLs with the new token.
    urls: SessionUrlsDoc,
}

/// A page of sessions.
#[derive(ToSchema)]
#[schema(as = SessionList)]
#[allow(dead_code)]
pub struct SessionListDoc {
    /// Sessions.
    items: Vec<SessionViewDoc>,
    /// The after value of the next page; null on the last page.
    next: Option<String>,
}

/// Queue settings of a team.
#[derive(ToSchema)]
#[schema(as = TeamQueue)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct TeamQueueDoc {
    /// Waiting requests per replica.
    max_length: u32,
    /// Longest wait.
    max_wait_seconds: u64,
}

/// TTL settings of a team.
#[derive(ToSchema)]
#[schema(as = TeamTtl)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct TeamTtlDoc {
    /// Idle TTL when none is asked for.
    idle_default_seconds: u64,
    /// Largest idle TTL.
    idle_max_seconds: u64,
    /// Max TTL when none is asked for.
    max_default_seconds: u64,
    /// Largest max TTL.
    max_max_seconds: u64,
}

/// An egress allow rule.
#[derive(ToSchema)]
#[schema(as = EgressRule)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct EgressRuleDoc {
    /// Destination CIDR.
    cidr: Option<String>,
    /// Destination host name (Cilium only).
    fqdn: Option<String>,
    /// In-cluster namespace.
    namespace: Option<String>,
    /// In-cluster pod labels.
    pod_selector: Option<BTreeMap<String, String>>,
    /// Ports.
    ports: Vec<u16>,
}

/// Egress of a team (enforced by NetworkPolicy).
#[derive(ToSchema)]
#[schema(as = TeamEgress)]
#[allow(dead_code)]
pub struct TeamEgressDoc {
    /// Public internet allowed.
    internet: bool,
    /// Extra destinations.
    allow: Vec<EgressRuleDoc>,
}

/// A team's usage and policy.
#[derive(ToSchema)]
#[schema(as = TeamInfo)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct TeamInfoDoc {
    /// Team name.
    name: String,
    /// Sessions ready or ending.
    active: u32,
    /// Sessions starting.
    starting: u32,
    /// The team's session limit.
    limit: u32,
    /// Requests waiting on this replica.
    queued: u32,
    /// Per-user soft limit.
    max_sessions_per_user: u32,
    /// Queue settings.
    queue: TeamQueueDoc,
    /// Allowed kinds.
    kinds: Vec<String>,
    /// Allowed browsers.
    browsers: Vec<String>,
    /// TTL settings.
    ttl: TeamTtlDoc,
    /// Egress.
    egress: TeamEgressDoc,
}

/// Teams.
#[derive(ToSchema)]
#[schema(as = TeamList)]
#[allow(dead_code)]
pub struct TeamListDoc {
    /// Teams.
    items: Vec<TeamInfoDoc>,
}

/// The API description.
#[derive(OpenApi)]
#[openapi(
    info(title = "FastSteer", description = "Kubernetes-native browser session broker for Playwright tests and AI agents", license(name = "Apache-2.0")),
    paths(
        crate::info::get_info, playwright_doc, playwright_minor_doc,
        create_session_doc, list_sessions_doc, get_session_doc, delete_session_doc, rotate_token_doc, teams_doc,
        cdp_implicit_doc, cdp_json_doc, cdp_browser_doc,
        session_events_doc, screencast_doc, audit_doc, by_ref_doc, mcp_doc,
    ),
    components(schemas(
        Info, PlaywrightInfo, CdpInfo, LiveViewInfo, EgressInfo, PrepullInfo, LimitsInfo, AuthInfo, ApiErrorBody,
        CreateSessionDoc, TtlDoc, OwnerDoc, LinksDoc, SessionViewDoc, SessionUrlsDoc, CreatedSessionDoc, TokenRotatedDoc,
        SessionListDoc, TeamQueueDoc, TeamTtlDoc, EgressRuleDoc, TeamEgressDoc, TeamInfoDoc, TeamListDoc,
        AuditEventDoc, SessionEventListDoc, LiveViewTargetDoc, LiveViewTargetsDoc, LiveViewFrameDoc,
        LiveViewEndedDoc, LiveViewErrorDoc, LiveViewSelectDoc,
    )),
    modifiers(&Bearer),
    tags(
        (name = "info", description = "Installation features"),
        (name = "sessions", description = "Sessions and teams"),
        (name = "playwright", description = "Playwright connections"),
        (name = "cdp", description = "Chrome DevTools Protocol connections"),
        (name = "live view", description = "Read-only live view of a session"),
        (name = "mcp", description = "Model Context Protocol endpoint for agents"),
        (name = "audit", description = "Audit query"),
    )
)]
pub struct ApiDoc;

/// The document as pretty JSON with a trailing newline, with the crate version.
pub fn json() -> String {
    let mut doc = ApiDoc::openapi();
    doc.info.version = crate::VERSION.to_string();
    let mut s = doc.to_pretty_json().unwrap_or_default();
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_file_is_current() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../schemas/openapi.json");
        let committed = std::fs::read_to_string(path).unwrap_or_default();
        assert!(
            committed == json(),
            "schemas/openapi.json is stale: run `faststeer openapi --out schemas/openapi.json`"
        );
    }

    #[test]
    fn document_lists_routes() {
        let v: serde_json::Value = serde_json::from_str(&json()).unwrap();
        for p in [
            "/api/v1/info",
            "/playwright",
            "/playwright/{minor}",
            "/api/v1/sessions",
            "/api/v1/sessions/{id}",
            "/api/v1/sessions/{id}/token",
            "/api/v1/teams",
            "/cdp",
            "/cdp/{id}/json/version",
            "/cdp/{id}/devtools/browser",
            "/api/v1/sessions/{id}/events",
            "/api/v1/sessions/{id}/screencast",
            "/api/v1/audit",
            "/r/{ref}",
            "/mcp",
        ] {
            assert!(v["paths"].get(p).is_some(), "{p}");
        }
        assert_eq!(
            v["components"]["securitySchemes"]["bearer"]["scheme"],
            "bearer"
        );
    }

    fn props(v: &serde_json::Value, schema: &str) -> Vec<String> {
        let mut k: Vec<String> = v["components"]["schemas"][schema]["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("schema {schema}"))
            .keys()
            .cloned()
            .collect();
        k.sort();
        k
    }

    fn keys(v: &serde_json::Value) -> Vec<String> {
        let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    }

    #[test]
    fn schemas_match_the_serialized_shapes() {
        use faststeer_core::ids::SessionToken;
        use faststeer_core::model::{SessionUrls, SessionView};
        use faststeer_core::policy::TeamPolicy;
        let doc: serde_json::Value = serde_json::from_str(&json()).unwrap();
        let spec = faststeer_core::testing::fixtures::cdp_spec("web", "alice@example.com");
        let rec = crate::scheduler::queued_record(&spec);
        let url = url::Url::parse("https://faststeer.example.com").unwrap();
        let view = serde_json::to_value(SessionView::from_record(&rec, &url)).unwrap();
        assert_eq!(props(&doc, "SessionView"), keys(&view));
        assert_eq!(props(&doc, "Owner"), keys(&view["owner"]));
        assert_eq!(props(&doc, "Ttl"), keys(&view["ttl"]));
        assert_eq!(props(&doc, "SessionLinks"), keys(&view["links"]));
        let urls = serde_json::to_value(SessionUrls::for_cdp(
            &url,
            &spec.id,
            &SessionToken::generate(),
        ))
        .unwrap();
        assert_eq!(props(&doc, "SessionUrls"), keys(&urls));
        let team = TeamPolicy::builtin(faststeer_core::ids::TeamName::parse("web").unwrap());
        let egress = serde_json::to_value(&team.egress).unwrap();
        assert_eq!(props(&doc, "TeamEgress"), keys(&egress));
        let ev = franshub_access::AuditEvent {
            id: 0,
            at: chrono::Utc::now(),
            principal: "alice@example.com".into(),
            principal_kind: Some("user".into()),
            roles: String::new(),
            scope: Some("web".into()),
            action: "session.create".into(),
            detail: serde_json::json!({"sessionId": spec.id.as_str()}),
        };
        assert_eq!(
            props(&doc, "AuditEvent"),
            keys(&crate::events::view(&ev, crate::events::Reader::Owner))
        );
        let target = crate::live_view::TargetInfo {
            id: faststeer_core::ids::TargetId::parse("ABCDEF0123456789ABCDEF0123456789").unwrap(),
            url: "https://example.com/".into(),
            title: "t".into(),
            kind: "page".into(),
        };
        let tm = crate::live_view::targets_message(&[target], false);
        assert_eq!(props(&doc, "LiveViewTargets"), keys(&tm));
        assert_eq!(props(&doc, "LiveViewTarget"), keys(&tm["items"][0]));
        assert_eq!(
            props(&doc, "CreateSession"),
            [
                "browser",
                "kind",
                "labels",
                "ref",
                "team",
                "ttl",
                "wait",
                "waitSeconds"
            ]
        );
    }
}

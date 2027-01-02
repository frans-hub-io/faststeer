//! The MCP endpoint `POST /mcp` and `GET /mcp` (`30-interfaces.md` §4.5): Streamable HTTP through
//! `rmcp`, stateless, JSON answers. Before `rmcp` sees a request: the `Host` allow-list (421,
//! before routing), the `Origin` check (403 unless absent, the public URL's origin or one of
//! `server.allowedOrigins`), and platform authentication (401; a sign-in cookie also needs
//! `X-FransHub-Request: 1`). The body is limited to 256 KiB (413).
//!
//! Tools: `list_browsers`, `create_session`, `list_sessions`, `get_session`, `end_session`, each
//! authorised exactly like its REST route (§3.2: the same functions run). A refused call is a
//! JSON-RPC error whose `data` is `{"code": <§2.6 code>, "details"?}`; messages never carry a
//! session token. `create_session` returns the session token inside `cdpWebSocketUrl` (the only
//! place it appears; `rmcp` itself logs tool results at debug, so `serve` holds it at `warn`
//! whatever `RUST_LOG` says: [`crate::cli::PINNED_LOG_TARGETS`]).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::request::Parts;
use axum::middleware::{self, Next};
use axum::response::Response;
use faststeer_core::access::SessionAction;
use faststeer_core::error::{ErrorCode, ErrorReply};
use faststeer_core::limits;
use faststeer_core::model::{BrowserName, SessionUrls, SessionView};
use faststeer_core::policy::TtlRequest;
use franshub_auth::Auth;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, Implementation, ListToolsResult,
    PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool, ToolAnnotations,
};
use rmcp::service::RequestContext;
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler};
use schemars::JsonSchema;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::redact::scrub_tokens;
use crate::refusal;
use crate::session_auth;
use crate::sessions::{self, CreateSession};
use crate::state::AppState;

/// Route of the MCP endpoint.
pub const ROUTE: &str = "/mcp";
/// Largest `list_sessions` page.
pub const MAX_LIST: u32 = 50;

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct NoArgs {}

/// `create_session` arguments.
#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateArgs {
    /// Team; required when you may create sessions in several teams.
    team: Option<String>,
    /// Max TTL in seconds, at most the team's maximum.
    ttl_seconds: Option<u64>,
    /// Your reference for the session: 1-64 of A-Z, a-z, 0-9, '.', '_', '-'.
    #[serde(rename = "ref")]
    client_ref: Option<String>,
    /// Labels; keys from the team's allowed user labels.
    labels: Option<BTreeMap<String, String>>,
}

/// `list_sessions` arguments.
#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ListArgs {
    /// Only this team.
    team: Option<String>,
    /// Only your own sessions.
    mine: Option<bool>,
    /// 1 to 50 (default 50).
    limit: Option<u32>,
}

/// `get_session` and `end_session` arguments.
#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SessionArgs {
    /// Session id.
    session_id: String,
}

struct ToolSpec {
    name: &'static str,
    description: &'static str,
    schema: fn() -> Value,
    read_only: bool,
    /// Ends something that cannot be brought back (MCP `destructiveHint`).
    destructive: bool,
}

fn schema<T: JsonSchema>() -> Value {
    serde_json::to_value(schemars::schema_for!(T)).unwrap_or_else(|_| json!({"type": "object"}))
}

const TOOLS: &[ToolSpec] = &[
    ToolSpec {
        name: "list_browsers",
        description: "Browsers this FastSteer offers: Playwright versions, the CDP browser and its version, and the teams you may create sessions in.",
        schema: schema::<NoArgs>,
        destructive: false,
        read_only: true,
    },
    ToolSpec {
        name: "create_session",
        description: "Starts a Chromium session for CDP clients (Puppeteer, Playwright connectOverCDP, browser agents) and waits until it is ready. Returns sessionId, cdpWebSocketUrl (carries the session token: treat it as a secret), viewUrl and expiresAt.",
        schema: schema::<CreateArgs>,
        destructive: false,
        read_only: false,
    },
    ToolSpec {
        name: "list_sessions",
        description: "Sessions of the teams you may read, newest first.",
        schema: schema::<ListArgs>,
        destructive: false,
        read_only: true,
    },
    ToolSpec {
        name: "get_session",
        description: "One session by id.",
        schema: schema::<SessionArgs>,
        destructive: false,
        read_only: true,
    },
    ToolSpec {
        name: "end_session",
        description: "Ends a session (yours, or one you may end in your team).",
        schema: schema::<SessionArgs>,
        destructive: true,
        read_only: false,
    },
];

/// Tool definitions as listed.
pub fn tools() -> Vec<Tool> {
    TOOLS
        .iter()
        .map(|t| {
            let schema = match (t.schema)() {
                Value::Object(m) => m,
                _ => serde_json::Map::new(),
            };
            let mut tool = Tool::new(t.name, t.description, Arc::new(schema));
            tool.annotations = Some(if t.read_only {
                ToolAnnotations::new().read_only(true)
            } else if t.destructive {
                ToolAnnotations::new()
                    .read_only(false)
                    .destructive(true)
                    .idempotent(true)
            } else {
                ToolAnnotations::new().read_only(false).destructive(false)
            });
            tool
        })
        .collect()
}

/// The JSON-RPC error of a refusal: `data.code` is the §2.6 code.
pub fn tool_error(r: &ErrorReply) -> McpError {
    let code = if r.status() == 400 {
        rmcp::model::ErrorCode::INVALID_PARAMS
    } else {
        rmcp::model::ErrorCode(-32000)
    };
    let mut data = json!({"code": r.code.as_str()});
    if let Some(d) = &r.details {
        data["details"] = d.clone();
    }
    McpError::new(code, scrub_tokens(&r.message).into_owned(), Some(data))
}

fn args<T: DeserializeOwned>(a: Value) -> Result<T, ErrorReply> {
    serde_json::from_value(a).map_err(|e| {
        let msg = e.to_string();
        ErrorReply::bad_field(
            "arguments",
            format!(
                "invalid arguments: {}",
                faststeer_core::model::truncate_utf8(&msg, 200)
            ),
        )
    })
}

/// The MCP server of one request.
#[derive(Clone)]
pub struct McpServer {
    s: AppState,
}

struct Caller {
    auth: Auth,
    parts: Parts,
}

impl McpServer {
    fn caller(ctx: &RequestContext<RoleServer>) -> Result<Caller, ErrorReply> {
        let parts = ctx
            .extensions
            .get::<Parts>()
            .cloned()
            .ok_or_else(ErrorReply::unauthorized)?;
        let auth = parts
            .extensions
            .get::<Auth>()
            .cloned()
            .ok_or_else(ErrorReply::unauthorized)?;
        Ok(Caller { auth, parts })
    }

    async fn run(&self, name: &str, a: Value, c: &Caller) -> Result<Value, ErrorReply> {
        let s = &self.s;
        let p = &c.auth.principal;
        let remote = crate::edge::remote_of(&c.parts.extensions);
        match name {
            "list_browsers" => {
                let _: NoArgs = args(a)?;
                let teams: Vec<&str> = s
                    .teams
                    .iter()
                    .filter(|t| p.allowed(&s.perms.create, Some(t.name.as_str())))
                    .map(|t| t.name.as_str())
                    .collect();
                let minors: Vec<String> = s
                    .images
                    .supported_minors()
                    .iter()
                    .map(|m| m.to_string())
                    .collect();
                Ok(json!({
                    "playwright": minors,
                    "cdp": {"browser": BrowserName::Chromium.as_str(), "version": s.images.resolve_cdp().version},
                    "teams": teams,
                }))
            }
            "create_session" => {
                let x: CreateArgs = args(a)?;
                let req = CreateSession {
                    kind: Some("cdp".into()),
                    team: x.team,
                    browser: None,
                    ttl: x.ttl_seconds.map(|t| TtlRequest {
                        idle_seconds: None,
                        max_seconds: Some(t),
                    }),
                    client_ref: x.client_ref,
                    labels: x.labels,
                    wait: Some(true),
                    wait_seconds: None,
                };
                let (rec, token) =
                    sessions::create_and_wait(s, &c.auth, &c.parts.headers, req).await?;
                session_auth::remember_token(s, remote, &rec.spec.id, &token);
                let urls = SessionUrls::for_cdp(&s.public_url, &rec.spec.id, &token);
                tracing::info!(session_id = %rec.spec.id, "session created through MCP");
                Ok(json!({
                    "sessionId": rec.spec.id,
                    "cdpWebSocketUrl": urls.cdp_web_socket,
                    "viewUrl": urls.view,
                    "expiresAt": rec.expires_at(),
                }))
            }
            "list_sessions" => {
                let x: ListArgs = args(a)?;
                let limit = x.limit.unwrap_or(MAX_LIST);
                if !(1..=MAX_LIST).contains(&limit) {
                    return Err(ErrorReply::bad_field(
                        "limit",
                        format!("limit must be 1 to {MAX_LIST}"),
                    ));
                }
                let mut q = vec![("limit".to_string(), limit.to_string())];
                if let Some(t) = x.team {
                    q.push(("team".into(), t));
                }
                if x.mine == Some(true) {
                    q.push(("owner".into(), "me".into()));
                }
                let v = sessions::list_for(s, p, &q)?;
                Ok(json!({"items": v["items"]}))
            }
            "get_session" => {
                let x: SessionArgs = args(a)?;
                let acc = crate::session_auth::authorize_principal(
                    s,
                    p.clone(),
                    &x.session_id,
                    SessionAction::Read,
                    ROUTE,
                    remote,
                )?;
                Ok(json!(SessionView::from_record(&acc.record, &s.public_url)))
            }
            "end_session" => {
                let x: SessionArgs = args(a)?;
                let acc = crate::session_auth::authorize_principal(
                    s,
                    p.clone(),
                    &x.session_id,
                    SessionAction::End,
                    ROUTE,
                    remote,
                )?;
                sessions::end_with(s, &acc).await;
                Ok(json!({"ended": true}))
            }
            other => Err(ErrorReply::bad_field(
                "name",
                format!(
                    "unknown tool {}",
                    faststeer_core::model::truncate_utf8(other, 64)
                ),
            )),
        }
    }
}

impl ServerHandler for McpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("faststeer", crate::VERSION))
            .with_instructions(
                "FastSteer runs browsers in Kubernetes. create_session starts a Chromium for a CDP client and returns its WebSocket URL; end_session ends it when you are done.",
            )
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(ListToolsResult::with_all_items(tools()))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let caller = Self::caller(&context).map_err(|r| tool_error(&r))?;
        let a = Value::Object(request.arguments.clone().unwrap_or_default());
        match self.run(&request.name, a, &caller).await {
            Ok(v) => Ok(CallToolResult::structured(v).into()),
            Err(r) => {
                tracing::info!(tool = %faststeer_core::model::truncate_utf8(&request.name, 64), code = r.code.as_str(), "MCP tool call refused");
                Err(tool_error(&r))
            }
        }
    }
}

/// Origin check and platform authentication before `rmcp`.
async fn guard(State(s): State<AppState>, req: Request, next: Next) -> Response {
    let (mut parts, body) = req.into_parts();
    if !crate::guard::ws_origin_allowed(&parts.headers, &s.ws_origins) {
        tracing::info!(route = ROUTE, "MCP request refused: foreign origin");
        return refusal::json(&ErrorReply::new(
            ErrorCode::Forbidden,
            "Requests from this web page's origin are not allowed.",
        ));
    }
    match session_auth::authenticate(&s, &parts).await {
        Ok(a) => {
            parts.extensions.insert(a);
            match read_body(&parts.headers, body).await {
                Ok(body) => next.run(Request::from_parts(parts, body)).await,
                Err(r) => refusal::json(&r),
            }
        }
        Err(e) => refusal::json(&e.reply()),
    }
}

/// The request body, read up to [`limits::MCP_BODY`] here so that a larger one gets the
/// uniform `413 payload_too_large` (rmcp would answer in plain text).
async fn read_body(headers: &axum::http::HeaderMap, body: Body) -> Result<Body, ErrorReply> {
    let limit = limits::MCP_BODY.default;
    let declared = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    if declared.is_some_and(|n| n > limit) {
        return Err(ErrorReply::payload_too_large(limit));
    }
    match axum::body::to_bytes(body, usize::try_from(limit).unwrap_or(usize::MAX)).await {
        Ok(bytes) => Ok(Body::from(bytes)),
        Err(e) => {
            if e.into_inner().is::<http_body_util::LengthLimitError>() {
                Err(ErrorReply::payload_too_large(limit))
            } else {
                Err(ErrorReply::bad_field(
                    "body",
                    "the request body could not be read",
                ))
            }
        }
    }
}

/// `/mcp`.
pub fn router(state: &AppState) -> Router<AppState> {
    let st = state.clone();
    let cfg = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_sse_keep_alive(None)
        .disable_allowed_hosts()
        .with_cancellation_token(state.shutdown.child_token())
        .with_max_request_body_bytes(limits::MCP_BODY.default as usize);
    let svc = StreamableHttpService::new(
        move || Ok(McpServer { s: st.clone() }),
        Arc::new(NeverSessionManager::default()),
        cfg,
    );
    Router::new()
        .route_service(ROUTE, svc)
        .layer(middleware::from_fn_with_state(state.clone(), guard))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_tools_with_their_names() {
        let names: Vec<String> = tools().iter().map(|t| t.name.to_string()).collect();
        assert_eq!(
            names,
            [
                "list_browsers",
                "create_session",
                "list_sessions",
                "get_session",
                "end_session"
            ]
        );
        let create = &tools()[1];
        let props = create.input_schema["properties"].as_object().unwrap();
        let mut keys: Vec<&String> = props.keys().collect();
        keys.sort();
        assert_eq!(keys, ["labels", "ref", "team", "ttlSeconds"]);
        let get = &tools()[3];
        assert!(get.input_schema["properties"].get("sessionId").is_some());
    }

    #[test]
    fn errors_carry_the_core_code_and_no_token() {
        let r = ErrorReply::new(
            ErrorCode::Forbidden,
            "no fss_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA here",
        );
        let e = tool_error(&r);
        assert_eq!(e.data.as_ref().unwrap()["code"], "forbidden");
        assert!(!e.message.contains("fss_AAAA"), "{}", e.message);
        let e = tool_error(&ErrorReply::team_required(&[]));
        assert_eq!(e.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert_eq!(e.data.unwrap()["code"], "team_required");
    }
}

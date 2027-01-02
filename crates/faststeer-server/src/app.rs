//! Wiring of `serve`: the routers, the listeners and the shutdown sequence.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use axum::Router;
use axum::http::{HeaderValue, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use faststeer_core::config::Config;
use faststeer_core::metrics as m;
use faststeer_core::model::EndReason;
use franshub_auth::Platform;
use franshub_http::{ApiError, Csp, SecurityHeaders, ServeOptions, TlsFiles, security_headers};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::state::{AppState, Wiring};
use crate::{
    cdp, edge, events, guard, info, live_view, mcp, openapi, ops, playwright, redact, sessions, ui,
};

/// Longest wait for session ends and audit writes once the connections are closed.
pub const FINAL_FLUSH: Duration = Duration::from_secs(5);

async fn openapi_json() -> Response {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        openapi::json(),
    )
        .into_response()
}

async fn not_found() -> ApiError {
    ApiError::not_found("route")
}

/// The policy of every answer that is not the UI: nothing loads, and a page made of it could
/// neither send a form nor change where links go.
fn api_csp() -> Option<Csp> {
    let add = |csp: Csp, directive| csp.allow(directive, "'none'").ok();
    SecurityHeaders::default()
        .csp
        .and_then(|c| add(c, "form-action"))
        .and_then(|c| add(c, "base-uri"))
}

/// Unsent bytes the kernel holds for one client connection. Without it a client that does not
/// read lets the send buffer grow to several MiB, which count against the memory limit.
const UNSENT_PER_CONNECTION: u32 = 256 * 1024;

/// Receive buffer of a client connection: what the kernel holds of data the broker has not read
/// yet. Without it the kernel lets the buffer of a fast sender grow to several MiB.
const RECEIVE_BUFFER: usize = 256 * 1024;

/// Bounds the kernel buffers of the connections that `listener` accepts, which inherit them.
fn bound_kernel_buffers(listener: &TcpListener) {
    let s = socket2::SockRef::from(listener);
    if let Err(e) = s.set_recv_buffer_size(RECEIVE_BUFFER) {
        tracing::debug!(error = %e, "SO_RCVBUF could not be set");
    }
    if let Err(e) = s.set_tcp_notsent_lowat(UNSENT_PER_CONNECTION) {
        tracing::debug!(error = %e, "TCP_NOTSENT_LOWAT is not available");
    }
}

/// The main router: Playwright, CDP, the REST API, the live view, MCP, the platform routes, the
/// OpenAPI document and the embedded UI (its catch-all route serves the UI's client-side routes;
/// every API route above takes precedence).
///
/// Outermost first: [`edge::header_limits`] (431 over §9), [`redact::strip_path_token`] (before
/// routing, so the path token never reaches the router, extractors or `OriginalUri`),
/// [`redact::request_span`] (route templates in logs and traces), [`edge::client_addr`], the
/// `Host` allow-list, the limits of the sign-in routes, then the routes with the security headers and the
/// HTTP metrics (by matched route template).
pub fn router(state: AppState) -> Router {
    let https = state
        .cfg
        .server
        .public_url
        .as_ref()
        .is_some_and(|u| u.scheme() == "https");
    let headers = Arc::new(SecurityHeaders {
        hsts: https.then(|| Duration::from_secs(365 * 24 * 3600)),
        csp: api_csp(),
    });
    let oidc = if state.platform.oidc().is_some() {
        state.platform.oidc_router::<AppState>()
    } else {
        ui::sso_disabled_router::<AppState>()
    };
    let hosts = state.hosts.clone();
    let trusted = state.trusted_proxies.clone();
    let logins = state.logins.clone();
    let st = state.clone();
    let mcp = mcp::router(&state);
    let routes = Router::new()
        .route(playwright::ROUTE, get(playwright::connect_latest))
        .route(playwright::ROUTE_MINOR, get(playwright::connect_minor))
        .route(cdp::ROUTE, get(cdp::implicit))
        .route(cdp::ROUTE_SESSION, any(cdp::session_route))
        .route("/api/v1/info", get(info::get_info))
        .route(sessions::ROUTE, get(sessions::list).post(sessions::create))
        .route(
            sessions::ROUTE_ONE,
            get(sessions::get_one).delete(sessions::delete_one),
        )
        .route(sessions::ROUTE_TOKEN, post(sessions::rotate_token))
        .route(events::ROUTE, get(events::list))
        .route(live_view::ROUTE, get(live_view::screencast))
        .route(sessions::ROUTE_TEAMS, get(sessions::teams))
        .route(sessions::ROUTE_AUDIT, get(sessions::audit_query))
        .route(sessions::ROUTE_REF, get(sessions::by_ref))
        .route("/api/openapi.json", get(openapi_json))
        .merge(mcp)
        .merge(
            franshub_auth::routes::<AppState>().layer(middleware::from_fn_with_state(
                state.clone(),
                edge::token_create_limit,
            )),
        )
        .merge(oidc)
        .merge(ui::router::<AppState>())
        .fallback(not_found)
        .with_state(state)
        .layer(middleware::from_fn_with_state(headers, security_headers))
        .layer(middleware::from_fn(franshub_observe::http_metrics));
    Router::new()
        .fallback_service(routes)
        .layer(middleware::from_fn_with_state(logins, edge::login_limit))
        .layer(middleware::from_fn_with_state(st, edge::sign_in_limit))
        .layer(middleware::from_fn_with_state(
            hosts,
            guard::host_allow_list,
        ))
        .layer(middleware::from_fn_with_state(trusted, edge::client_addr))
        .layer(middleware::from_fn(redact::request_span))
        .layer(middleware::from_fn(redact::strip_path_token))
        .layer(middleware::from_fn(edge::header_limits))
}

/// Serves until `shutdown` completes, then drains: `/readyz` fails, no new connections are
/// accepted, open sessions get `server.shutdownGraceSeconds` to finish, the rest end with
/// `shutdown`.
pub async fn serve(
    cfg: Arc<Config>,
    platform: Arc<Platform>,
    wiring: Wiring,
    metrics: Option<Router>,
    shutdown: impl Future<Output = ()> + Send,
) -> anyhow::Result<()> {
    let state = AppState::new(cfg.clone(), platform, wiring);
    for t in &state.teams {
        metrics::gauge!(m::TEAM_LIMIT, "team" => t.name.as_str().to_string())
            .set(f64::from(t.max_sessions));
    }
    let t = &cfg.server.tls;
    let tls = match (&t.cert_file, &t.key_file) {
        (Some(cert), Some(key)) => Some(
            franshub_http::server_config(&TlsFiles {
                cert_file: cert.clone(),
                key_file: key.clone(),
                client_ca_file: t.client_ca_file.clone(),
                client_auth_required: false,
            })
            .context("server.tls")?,
        ),
        _ => None,
    };
    let main = TcpListener::bind(cfg.server.listen)
        .await
        .with_context(|| format!("server.listen: cannot listen on {}", cfg.server.listen))?;
    bound_kernel_buffers(&main);
    let ops_listener = TcpListener::bind(cfg.server.metrics_listen)
        .await
        .with_context(|| {
            format!(
                "server.metricsListen: cannot listen on {}",
                cfg.server.metrics_listen
            )
        })?;
    let stop_ops = CancellationToken::new();
    let ops_task = tokio::spawn(franshub_http::serve(
        ops_listener,
        ops::router(state.clone(), metrics),
        None,
        stop_ops.clone().cancelled_owned(),
        ServeOptions::default(),
    ));
    let stop_main = CancellationToken::new();
    let main_task = tokio::spawn(franshub_http::serve(
        main,
        router(state.clone()),
        tls,
        stop_main.clone().cancelled_owned(),
        ServeOptions::default(),
    ));
    tracing::info!(listen = %cfg.server.listen, metrics = %cfg.server.metrics_listen, version = crate::VERSION, "FastSteer is serving");
    shutdown.await;
    tracing::info!(
        open = state.hooks.open_connections(),
        "shutting down: no new connections"
    );
    state.start_draining();
    stop_main.cancel();
    let deadline = Instant::now() + Duration::from_secs(cfg.server.shutdown_grace_seconds);
    while state.hooks.open_connections() > 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    state.hooks.request_end_all(EndReason::Shutdown);
    state.shutdown.cancel();
    let _ = tokio::time::timeout(FINAL_FLUSH, async {
        while state.hooks.open_connections() > 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        state.hooks.idle().await;
    })
    .await;
    main_task.abort();
    stop_ops.cancel();
    let _ = ops_task.await;
    tracing::info!("stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Linux doubles the value it is given for its own bookkeeping.
    #[tokio::test]
    async fn accepted_connections_have_bounded_receive_buffers() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        bound_kernel_buffers(&l);
        let _client = tokio::net::TcpStream::connect(l.local_addr().unwrap())
            .await
            .unwrap();
        let (s, _) = l.accept().await.unwrap();
        let size = socket2::SockRef::from(&s).recv_buffer_size().unwrap();
        assert!((1..=2 * RECEIVE_BUFFER).contains(&size), "{size}");
    }
}

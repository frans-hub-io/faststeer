//! Wiring of `serve`: the routers, the listeners and the shutdown sequence.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use axum::Router;
use axum::http::{HeaderValue, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use faststeer_core::config::Config;
use faststeer_core::ids::ReplicaId;
use faststeer_core::metrics as m;
use faststeer_core::model::EndReason;
use faststeer_core::testing::FakeBackend;
use franshub_auth::Platform;
use franshub_http::{ApiError, SecurityHeaders, ServeOptions, TlsFiles, security_headers};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::proxy::UnwiredProxy;
use crate::state::{AppState, Wiring};
use crate::{info, openapi, ops, playwright};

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

/// The main router: Playwright, `/api/v1/info`, the platform routes, the OpenAPI document.
pub fn router(state: AppState) -> Router {
    let https = state
        .cfg
        .server
        .public_url
        .as_ref()
        .is_some_and(|u| u.scheme() == "https");
    let headers = Arc::new(SecurityHeaders {
        hsts: https.then(|| Duration::from_secs(365 * 24 * 3600)),
        ..SecurityHeaders::default()
    });
    let oidc = state.platform.oidc_router::<AppState>();
    Router::new()
        .route(playwright::ROUTE, get(playwright::connect_latest))
        .route(playwright::ROUTE_MINOR, get(playwright::connect_minor))
        .route("/api/v1/info", get(info::get_info))
        .route("/api/openapi.json", get(openapi_json))
        .merge(franshub_auth::routes::<AppState>())
        .merge(oidc)
        .fallback(not_found)
        .with_state(state)
        .layer(middleware::from_fn_with_state(headers, security_headers))
        .layer(middleware::from_fn(franshub_observe::http_metrics))
        .layer(middleware::from_fn(franshub_observe::request_id))
}

/// Night-1 wiring: the in-memory backend and no Playwright proxy. `main` replaces it with
/// `KubeBackend::start` and the `faststeer_proxy` adapter once those crates are merged.
pub fn placeholder_wiring(replica: ReplicaId) -> Wiring {
    Wiring {
        backend: Arc::new(FakeBackend::default()),
        proxy: Arc::new(UnwiredProxy),
        replica,
    }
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

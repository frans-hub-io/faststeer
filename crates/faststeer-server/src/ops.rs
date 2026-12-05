//! The metrics listener: `/metrics`, `/healthz` (process alive) and `/readyz` (backend cache
//! synced, Kubernetes API reached recently, not shutting down).

use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use chrono::Utc;
use serde_json::{Value, json};

use crate::state::AppState;

async fn healthz() -> &'static str {
    "ok"
}

async fn readyz(State(s): State<AppState>) -> (StatusCode, Json<Value>) {
    let status = s.backend.status();
    let now = Utc::now();
    let backend = status.ready_at(now);
    let draining = s.draining();
    let ok = backend && !draining;
    let body = json!({
        "status": if ok { "ready" } else { "not ready" },
        "checks": {
            "cacheSynced": status.cache_synced,
            "apiContact": backend,
            "shuttingDown": draining,
        },
    });
    let code = if ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (code, Json(body))
}

/// The ops router; `metrics` is `franshub_observe::metrics_router` when telemetry is installed.
pub fn router(state: AppState, metrics: Option<Router>) -> Router {
    let r = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(state);
    match metrics {
        Some(m) => r.merge(m),
        None => r,
    }
}

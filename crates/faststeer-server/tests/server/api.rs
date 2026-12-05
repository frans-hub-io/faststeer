use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chrono::Utc;
use faststeer_core::backend::{BackendStatus, EgressStatus};
use faststeer_core::testing::FakeKnobs;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::common::*;

fn get(path: &str, token: Option<&str>) -> Request<Body> {
    let mut b = Request::builder()
        .uri(path)
        .header(header::HOST, "faststeer.example.com");
    if let Some(t) = token {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    b.body(Body::empty()).unwrap()
}

fn app() -> TestApp {
    TestApp::new(FakeKnobs::default(), FakeProxy::new(Mode::Accept))
}

#[tokio::test]
async fn info_needs_authentication() {
    let app = app();
    let (status, _, body) = app.send(get("/api/v1/info", None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["code"], "unauthorized");
}

#[tokio::test]
async fn info_shows_versions_and_details_only_with_settings_read() {
    let app = app();
    let (status, _, body) = app.send(get("/api/v1/info", Some(CI_TOKEN))).await;
    assert_eq!(status, StatusCode::OK);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["version"], faststeer_server::VERSION);
    assert_eq!(v["playwright"]["supported"], json!(["1.65"]));
    assert_eq!(
        v["playwright"]["browsers"]["1.65"],
        json!(["chromium", "firefox", "webkit"])
    );
    assert_eq!(v["cdp"], json!({"browser": "chromium", "version": "159"}));
    assert_eq!(v["liveView"], json!({"cdp": true, "playwright": false}));
    assert_eq!(
        v["auth"],
        json!({"oidc": false, "managedTokens": true, "auditQuery": false})
    );
    assert!(v.get("egress").is_none() && v.get("prepull").is_none() && v.get("limits").is_none());

    let (status, _, body) = app.send(get("/api/v1/info", Some(ADMIN_TOKEN))).await;
    assert_eq!(status, StatusCode::OK);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["egress"]["status"], "enforced");
    assert!(v["egress"]["checkedAt"].is_string());
    assert_eq!(v["prepull"], json!([]));
    assert_eq!(v["limits"]["listMax"], 200);
    assert_eq!(v["limits"]["startupTimeoutSeconds"], 60);
}

#[tokio::test]
async fn unknown_routes_are_json_404_and_openapi_is_public() {
    let app = app();
    let (status, _, body) = app.send(get("/api/v1/nothing", Some(CI_TOKEN))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["code"], "not_found");
    let (status, headers, body) = app.send(get("/api/openapi.json", None)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "application/json");
    assert_eq!(body, faststeer_server::openapi::json());
    assert_eq!(headers["x-content-type-options"], "nosniff");
    assert!(headers.contains_key("x-request-id"));
    assert!(headers.contains_key(header::STRICT_TRANSPORT_SECURITY));
}

#[tokio::test]
async fn platform_me_route_is_mounted() {
    let app = app();
    let (status, _, body) = app.send(get("/api/v1/me", Some(CI_TOKEN))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("\"ci\""));
}

async fn readyz(app: &TestApp) -> (StatusCode, Value) {
    let ops = faststeer_server::ops::router(app.state.clone(), None);
    let resp = ops.oneshot(get("/readyz", None)).await.unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap())
}

#[tokio::test]
async fn readyz_follows_the_backend_and_shutdown() {
    let app = app();
    let ops = faststeer_server::ops::router(app.state.clone(), None);
    let resp = ops.oneshot(get("/healthz", None)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let (status, v) = readyz(&app).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["status"], "ready");
    app.backend.set_status(BackendStatus {
        cache_synced: false,
        last_api_contact: Some(Utc::now()),
        egress: EgressStatus::Unknown,
        prepull: vec![],
        warm: vec![],
    });
    let (status, v) = readyz(&app).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(v["checks"]["cacheSynced"], false);
    app.backend.set_status(BackendStatus {
        cache_synced: true,
        last_api_contact: Some(Utc::now()),
        egress: EgressStatus::Unknown,
        prepull: vec![],
        warm: vec![],
    });
    assert_eq!(readyz(&app).await.0, StatusCode::OK);
    app.state.start_draining();
    let (status, v) = readyz(&app).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(v["checks"]["shuttingDown"], true);
}

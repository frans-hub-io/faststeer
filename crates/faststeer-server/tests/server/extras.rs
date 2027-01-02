//! Session events, `/r/{ref}`, the `ref` list filter, `/api/v1/audit`, the embedded UI and the
//! FastProof signals against a stub server.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::post;
use faststeer_core::audit::AttachAuth;
use faststeer_core::hooks::{ConnInfo, ConnKind, ProxyHooks};
use faststeer_core::ids::{SessionId, TeamName};
use faststeer_core::model::EndReason;
use faststeer_core::testing::FakeKnobs;
use faststeer_server::fastproof::{Signals, Target};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::common::*;

async fn get_json(app: &TestApp, path: &str, token: &str) -> (StatusCode, Value) {
    let (s, _, body) = app
        .send(bearer(req("GET", path), token).body(Body::empty()).unwrap())
        .await;
    (s, serde_json::from_str(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn session_events_follow_read_access() {
    let yaml = config_yaml().replace("cdp:\n", "cdp:\n  navigationAudit: path\n");
    let app = TestApp::with_config(&yaml, FakeKnobs::default(), FakeProxy::new(Mode::Accept));
    let (id, token, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let sid = SessionId::parse(&id).unwrap();
    let conn = ConnInfo {
        session: sid.clone(),
        team: TeamName::parse("web").unwrap(),
        principal: "ci".into(),
        auth: AttachAuth::Owner,
        kind: ConnKind::CdpPage,
        remote: "198.51.100.7".parse().unwrap(),
    };
    app.state.hooks.on_navigation(
        &conn,
        &url::Url::parse("https://example.com/account/42?q=secret").unwrap(),
        "Page.navigate",
    );
    let (s, _, _) = app
        .send(
            req("GET", &format!("/api/v1/sessions/{id}"))
                .header("x-faststeer-session-token", "fss_wrong")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    app.state.hooks.idle().await;
    let path = format!("/api/v1/sessions/{id}/events");
    let (s, v) = get_json(&app, &path, CI_TOKEN).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let items = v["items"].as_array().unwrap();
    let actions: Vec<&str> = items
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert!(
        actions.contains(&"session.create") && actions.contains(&"session.start"),
        "{actions:?}"
    );
    assert!(
        !actions.contains(&"session.denied"),
        "denied records stay in the audit sink"
    );
    let mut keys: Vec<&String> = items[0].as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "action",
            "at",
            "detail",
            "id",
            "principal",
            "principalKind",
            "roles",
            "scope"
        ]
    );
    let ids: Vec<i64> = items.iter().map(|e| e["id"].as_i64().unwrap()).collect();
    assert!(ids.windows(2).all(|w| w[0] < w[1]), "{ids:?}");
    let nav = |v: &Value| {
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["action"] == "navigation.requested")
            .map(|e| e["detail"]["url"].as_str().unwrap().to_string())
    };
    assert_eq!(nav(&v).unwrap(), "https://example.com/account/42");
    let start = |v: &Value| {
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["action"] == "session.start")
            .map(|e| e["detail"].clone())
            .unwrap()
    };
    let d = start(&v);
    assert!(d.get("pod").is_some() && d.get("node").is_some(), "{d}");
    let (s, v) = get_json(&app, &path, LEAD_TOKEN).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(nav(&v).unwrap(), "https://example.com");
    assert!(start(&v).get("pod").is_some(), "team members keep the pod");
    let (s, _, body) = app
        .send(
            req("GET", &path)
                .header("x-faststeer-session-token", token.as_str())
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(!body.contains(&token));
    let v: Value = serde_json::from_str(&body).unwrap();
    let d = start(&v);
    assert!(
        d.get("pod").is_none() && d.get("node").is_none(),
        "I-02: a session-token reader learns no pod or node: {d}"
    );
    assert_eq!(nav(&v).unwrap(), "https://example.com");
    let scoped = app.scoped_token("data-reader", "viewer", "data").await;
    let (s, _) = get_json(&app, &path, &scoped).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = get_json(
        &app,
        &format!("/api/v1/sessions/{}/events", SessionId::generate()),
        CI_TOKEN,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn ref_links_and_the_ref_filter() {
    let app = TestApp::basic();
    let (old, _, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web", "ref": "ci-77"})).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    let (new, _, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web", "ref": "ci-77"})).await;
    let loc = |h: &HeaderMap| h[header::LOCATION].to_str().unwrap().to_string();
    let (s, h, _) = app
        .send(
            bearer(req("GET", "/r/ci-77"), CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::FOUND);
    assert_eq!(
        loc(&h),
        format!("https://faststeer.example.com/sessions/{new}")
    );
    assert_ne!(old, new);
    let (s, h, _) = app
        .send(req("GET", "/r/ci-77").body(Body::empty()).unwrap())
        .await;
    assert_eq!(s, StatusCode::FOUND);
    assert_eq!(loc(&h), "https://faststeer.example.com/sessions?ref=ci-77");
    let (_, h, _) = app
        .send(
            bearer(req("GET", "/r/unknown-ref"), CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(
        loc(&h),
        "https://faststeer.example.com/sessions?ref=unknown-ref"
    );
    let scoped = app.scoped_token("data-reader", "viewer", "data").await;
    let (_, h, _) = app
        .send(
            bearer(req("GET", "/r/ci-77"), &scoped)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(loc(&h), "https://faststeer.example.com/sessions?ref=ci-77");
    let (s, _, _) = app
        .send(
            bearer(req("GET", "/r/a%20b"), CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (s, v) = get_json(&app, "/api/v1/sessions?ref=ci-77", CI_TOKEN).await;
    assert_eq!(s, StatusCode::OK);
    let ids: Vec<&str> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), 2);
    let (_, v) = get_json(&app, "/api/v1/sessions?ref=ci-77&limit=1", CI_TOKEN).await;
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    let next = v["next"].as_str().unwrap().to_string();
    let (_, v2) = get_json(
        &app,
        &format!("/api/v1/sessions?ref=ci-77&limit=1&after={next}"),
        CI_TOKEN,
    )
    .await;
    assert_eq!(v2["items"].as_array().unwrap().len(), 1);
    assert_ne!(v2["items"][0]["id"], v["items"][0]["id"]);
    assert!(v2["next"].is_null());
    let (_, v) = get_json(&app, "/api/v1/sessions?ref=other", CI_TOKEN).await;
    assert!(v["items"].as_array().unwrap().is_empty());
    let (s, v) = get_json(&app, "/api/v1/sessions?ref=a%20b", CI_TOKEN).await;
    assert_eq!(
        (s, v["details"]["field"].as_str()),
        (StatusCode::BAD_REQUEST, Some("ref"))
    );
}

#[tokio::test]
async fn audit_query_needs_postgres() {
    let app = TestApp::basic();
    let (s, _, _) = app
        .send(req("GET", "/api/v1/audit").body(Body::empty()).unwrap())
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, v) = get_json(&app, "/api/v1/audit", ADMIN_TOKEN).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(v["code"], "not_found");
}

#[tokio::test]
async fn ui_routes_and_headers() {
    let app = TestApp::basic();
    for path in [
        "/",
        "/sessions",
        "/sessions/abc",
        "/teams",
        "/tokens",
        "/about",
    ] {
        let (s, h, body) = app
            .send(req("GET", path).body(Body::empty()).unwrap())
            .await;
        assert!(
            s == StatusCode::OK || s == StatusCode::NOT_FOUND,
            "{path}: {s}"
        );
        assert!(
            body.contains("<html") || body.contains("<!doctype"),
            "{path}"
        );
        let csp = h[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(
            csp.contains("script-src 'self'") && csp.contains("img-src 'self' data: blob:"),
            "{csp}"
        );
        assert!(!csp.contains("unsafe-inline"), "{csp}");
        assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(h[header::CACHE_CONTROL], "no-cache");
        assert!(
            !body.contains("__CSP_NONCE__"),
            "{path}: the nonce placeholder was not replaced"
        );
        if faststeer_server::ui::embedded() {
            assert_eq!(s, StatusCode::OK, "{path}");
        }
    }
    for path in ["/api/v1/nothing", "/cdp/x", "/mcp/x", "/r/"] {
        let (s, h, _) = app
            .send(req("GET", path).body(Body::empty()).unwrap())
            .await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{path}");
        assert!(
            h[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("application/json"),
            "{path}"
        );
    }
    let (s, h, _) = app
        .send(
            req("GET", "/assets/missing-0123.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(
        h[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/plain")
    );
    let (_, h, _) = app
        .send(
            bearer(req("GET", "/api/v1/info"), CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(
        h[header::CONTENT_SECURITY_POLICY],
        "default-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'"
    );
}

/// Path, `Authorization` and body of one request the stub received.
type Received = (String, Option<String>, Value);

#[derive(Clone, Default)]
struct Stub {
    seen: Arc<Mutex<Vec<Received>>>,
    fail_first: Arc<Mutex<u32>>,
}

async fn signals(
    State(st): State<Stub>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: String,
) -> impl IntoResponse {
    let auth = headers
        .get(header::AUTHORIZATION)
        .map(|v| v.to_str().unwrap().to_string());
    st.seen.lock().unwrap().push((
        uri.path().to_string(),
        auth,
        serde_json::from_str(&body).unwrap_or(Value::Null),
    ));
    let mut f = st.fail_first.lock().unwrap();
    if *f > 0 {
        *f -= 1;
        return (StatusCode::SERVICE_UNAVAILABLE, "busy").into_response();
    }
    axum::Json(json!({"accepted": 1, "matched": 1, "pending": 0, "rejected": []})).into_response()
}

async fn stub(fail_first: u32) -> (url::Url, Stub) {
    let st = Stub::default();
    *st.fail_first.lock().unwrap() = fail_first;
    let app = Router::new()
        .route("/api/v1/projects/{key}/signals", post(signals))
        .with_state(st.clone());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (url::Url::parse(&format!("http://{addr}/")).unwrap(), st)
}

const FP_TOKEN: &str = "fp_signal_token_0123456789abcdef";
const TP: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

fn token_file() -> std::path::PathBuf {
    let p = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "fp-token-{}-{}",
        std::process::id(),
        SessionId::generate()
    ));
    std::fs::write(&p, format!("{FP_TOKEN}\n")).unwrap();
    p
}

async fn create_traced(app: &TestApp, traceparent: Option<&str>) -> SessionId {
    let mut b = bearer(req("POST", "/api/v1/sessions"), CI_TOKEN)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(tp) = traceparent {
        b = b.header("traceparent", tp);
    }
    let (s, _, body) = app
        .send(
            b.body(json_body(json!({"team": "web", "ref": "pw-3"})))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    SessionId::parse(v["session"]["id"].as_str().unwrap()).unwrap()
}

/// FS-R43: an abnormal end of a traced session pushes one `grid` signal in FastProof's shape,
/// retried after 5xx; normal ends, untraced sessions and teams without a project push nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fastproof_signals_on_abnormal_ends() {
    let (base, st) = stub(2).await;
    let stop = CancellationToken::new();
    let sig = Signals::start(
        Target {
            base,
            token_file: Some(token_file()),
            retry_delays: vec![Duration::from_millis(20); 3],
            attempt_timeout: Duration::from_secs(5),
            extra_roots_pem: None,
        },
        stop.clone(),
    );
    let app = TestApp::with_extras(
        &yaml_with("    fastproofProject: web-e2e\n"),
        FakeKnobs::default(),
        FakeProxy::new(Mode::Accept),
        None,
        Extras {
            live_view: None,
            fastproof: Some(sig),
        },
    );
    let crashed = create_traced(&app, Some(TP)).await;
    let normal = create_traced(&app, Some(TP)).await;
    let untraced = create_traced(&app, None).await;
    app.backend.kill(&normal, EndReason::IdleTimeout, "idle");
    app.backend.kill(&untraced, EndReason::Crashed, "crashed");
    app.backend
        .kill(&crashed, EndReason::OomKilled, "OOMKilled");
    eventually("three attempts", || st.seen.lock().unwrap().len() >= 3).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let seen = st.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 3, "two 503 answers and one success: {seen:?}");
    for (path, auth, body) in &seen {
        assert_eq!(path, "/api/v1/projects/web-e2e/signals");
        assert_eq!(auth.as_deref(), Some(format!("Bearer {FP_TOKEN}").as_str()));
        let items = body["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        let it = &items[0];
        assert_eq!(it["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(it["source"], "grid");
        assert_eq!(it["kind"], "browser_oom");
        assert!(it["at"].is_string());
        assert_eq!(it["detail"]["sessionId"], crashed.as_str());
        assert_eq!(it["detail"]["reason"], "oom_killed");
        assert_eq!(it["detail"]["ref"], "pw-3");
        assert_eq!(
            it["detail"]["owner"], "ci",
            "S2-08: the owner travels with the signal"
        );
        assert_eq!(it["detail"]["ownerKind"], "token");
        let mut keys: Vec<&String> = it.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(keys, ["at", "detail", "kind", "source", "traceId"]);
        assert!(
            it["detail"]
                .as_object()
                .unwrap()
                .values()
                .all(|v| !v.is_object() && !v.is_array())
        );
        assert!(it["detail"].to_string().len() <= 4096);
    }
    for l in app.lines.lock().unwrap().iter() {
        assert!(!l.contains(FP_TOKEN), "FastProof token in an audit line");
    }
    stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fastproof_without_project_or_reachable_server_never_blocks() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = l.local_addr().unwrap();
    drop(l);
    let stop = CancellationToken::new();
    let sig = Signals::start(
        Target {
            base: url::Url::parse(&format!("http://{dead}/")).unwrap(),
            token_file: Some(token_file()),
            retry_delays: vec![Duration::from_secs(30); 3],
            attempt_timeout: Duration::from_secs(1),
            extra_roots_pem: None,
        },
        stop.clone(),
    );
    let app = TestApp::with_extras(
        &yaml_with("    fastproofProject: web-e2e\n"),
        FakeKnobs::default(),
        FakeProxy::new(Mode::Accept),
        None,
        Extras {
            live_view: None,
            fastproof: Some(sig),
        },
    );
    let started = std::time::Instant::now();
    for _ in 0..2 {
        let id = create_traced(&app, Some(TP)).await;
        app.backend.kill(&id, EndReason::Crashed, "crashed");
        let (s, _, _) = app
            .send(
                bearer(req("DELETE", &format!("/api/v1/sessions/{id}")), CI_TOKEN)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(s, StatusCode::NO_CONTENT);
    }
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the session path waited for FastProof"
    );
    stop.cancel();
}

/// 0.1.0 acceptance: without OIDC a browser sent to sign in saw the raw JSON `sso_disabled`. A
/// page load of `/auth/login` now goes to the UI page that explains it; scripts still get the
/// JSON error.
#[tokio::test]
async fn without_oidc_a_browser_is_sent_to_the_explanation_page() {
    let app = TestApp::basic();
    let get = |accept: &str, dest: Option<&str>| {
        let mut b = req("GET", "/auth/login?return=%2Fsessions%2Fx").header(header::ACCEPT, accept);
        if let Some(d) = dest {
            b = b.header("sec-fetch-dest", d);
        }
        b.body(Body::empty()).unwrap()
    };
    let (s, h, _) = app
        .send(get(
            "text/html,application/xhtml+xml,*/*;q=0.8",
            Some("document"),
        ))
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(h[header::LOCATION], "/sso-not-configured");
    let (s, h, _) = app.send(get("*/*", Some("document"))).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(h[header::LOCATION], "/sso-not-configured");
    for accept in ["application/json", "*/*"] {
        let (s, _, body) = app.send(get(accept, None)).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{accept}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["code"], "sso_disabled", "{accept}");
    }
    let (s, _, body) = app
        .send(
            req("GET", "/auth/callback")
                .header(header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(body.contains("sso_disabled"), "{body}");
}

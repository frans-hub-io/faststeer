//! The per-team queue: FIFO order, `maxWait`, `maxLength`, the per-user limit, `NoCapacity`
//! back-off, client departure and the create rate limit.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{StatusCode, header};
use faststeer_core::backend::SessionBackend;
use faststeer_core::ids::{SessionId, TeamName};
use faststeer_core::model::{EndReason, SessionFilter};
use faststeer_core::testing::FakeKnobs;
use serde_json::{Value, json};
use tokio::task::JoinHandle;

use crate::common::*;

fn web() -> TeamName {
    TeamName::parse("web").unwrap()
}

fn one_slot(yaml: &str) -> TestApp {
    let mut knobs = FakeKnobs::default();
    knobs.slots.insert(web(), 1);
    TestApp::with_config(yaml, knobs, FakeProxy::new(Mode::Accept))
}

type Done = Arc<Mutex<Vec<(String, StatusCode, Value)>>>;

fn spawn_create(app: &TestApp, label: &str, token: &str, done: &Done) -> JoinHandle<()> {
    use tower::ServiceExt;
    let router = app.router.clone();
    let label = label.to_string();
    let token = token.to_string();
    let done = done.clone();
    tokio::spawn(async move {
        let resp = router
            .oneshot(
                bearer(req("POST", "/api/v1/sessions"), &token)
                    .body(json_body(json!({"team": "web"})))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let body = http_body_util::BodyExt::collect(resp.into_body())
            .await
            .unwrap()
            .to_bytes();
        let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        done.lock().unwrap().push((label, status, v));
    })
}

fn labels(done: &Done) -> Vec<String> {
    done.lock().unwrap().iter().map(|d| d.0.clone()).collect()
}

async fn end(app: &TestApp, done: &Done, label: &str) {
    let id = done
        .lock()
        .unwrap()
        .iter()
        .find(|d| d.0 == label)
        .map(|d| d.2["session"]["id"].as_str().unwrap().to_string())
        .unwrap();
    app.backend
        .end(
            &SessionId::parse(&id).unwrap(),
            EndReason::EndedByUser,
            None,
        )
        .await
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn queue_is_fifo_and_wakes_on_session_end() {
    let app = one_slot(&config_yaml());
    let done: Done = Arc::new(Mutex::new(Vec::new()));
    let _a = spawn_create(&app, "a", CI_TOKEN, &done);
    eventually("a", || labels(&done) == ["a"]).await;
    let _b = spawn_create(&app, "b", CI_TOKEN, &done);
    eventually("b queued", || app.state.scheduler.queued(&web()) == 1).await;
    let _c = spawn_create(&app, "c", OTHER_TOKEN, &done);
    eventually("c queued", || app.state.scheduler.queued(&web()) == 2).await;
    end(&app, &done, "a").await;
    eventually("b admitted", || labels(&done) == ["a", "b"]).await;
    assert_eq!(app.state.scheduler.queued(&web()), 1, "c still waits");
    end(&app, &done, "b").await;
    eventually("c admitted", || labels(&done) == ["a", "b", "c"]).await;
    for d in done.lock().unwrap().iter() {
        assert_eq!(d.1, StatusCode::CREATED, "{}", d.0);
    }
    app.state.hooks.idle().await;
    let queued = app.audit_of("session.queue");
    assert_eq!(queued.len(), 2);
    assert_eq!(queued[0]["fields"]["detail"]["position"], 1);
    assert_eq!(queued[1]["fields"]["detail"]["position"], 2);
    assert_eq!(queued[1]["fields"]["detail"]["queueLength"], 2);
}

#[tokio::test(start_paused = true)]
async fn queue_wait_ends_with_503_queue_timeout() {
    let app = one_slot(&yaml_with("    queue: {maxWaitSeconds: 5}\n"));
    create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let started = tokio::time::Instant::now();
    let (s, h, body) = app
        .send(
            bearer(req("POST", "/api/v1/sessions"), CI_TOKEN)
                .body(json_body(json!({"team": "web"})))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(started.elapsed() >= Duration::from_secs(5));
    assert!(started.elapsed() < Duration::from_secs(8));
    assert_eq!(h[header::RETRY_AFTER], "5");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["code"], "queue_timeout");
    assert_eq!(
        v["message"],
        "No session of team web became free within 5 seconds (the team's limit is 2 sessions); try again later."
    );
    app.state.hooks.idle().await;
    let end = app.audit_of("session.end");
    assert_eq!(end.len(), 1);
    assert_eq!(end[0]["fields"]["detail"]["reason"], "queue_timeout");
    assert_eq!(app.state.scheduler.queued(&web()), 0);
    assert_eq!(app.backend.created_count(), 1);
}

#[tokio::test(start_paused = true)]
async fn wait_seconds_shortens_the_wait() {
    let app = one_slot(&config_yaml());
    create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let started = tokio::time::Instant::now();
    let (s, _, _) = app
        .send(
            bearer(req("POST", "/api/v1/sessions"), CI_TOKEN)
                .body(json_body(json!({"team": "web", "waitSeconds": 3})))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test(start_paused = true)]
async fn full_queue_is_429_queue_full() {
    let app = one_slot(&yaml_with("    queue: {maxLength: 1}\n"));
    let done: Done = Arc::new(Mutex::new(Vec::new()));
    create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let _b = spawn_create(&app, "b", CI_TOKEN, &done);
    eventually("b queued", || app.state.scheduler.queued(&web()) == 1).await;
    let (s, h, body) = app
        .send(
            bearer(req("POST", "/api/v1/sessions"), OTHER_TOKEN)
                .body(json_body(json!({"team": "web"})))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(h[header::RETRY_AFTER], "5");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["code"], "queue_full");
    assert_eq!(
        v["message"],
        "Team web is at its limit of 2 sessions and 1 requests are already waiting, the most its queue holds; try again later."
    );
    assert_eq!(app.state.scheduler.queued(&web()), 1);
}

#[tokio::test(start_paused = true)]
async fn a_request_that_goes_away_leaves_the_queue_and_wakes_the_next() {
    let app = one_slot(&config_yaml());
    let done: Done = Arc::new(Mutex::new(Vec::new()));
    let _a = spawn_create(&app, "a", CI_TOKEN, &done);
    eventually("a", || labels(&done) == ["a"]).await;
    let b = spawn_create(&app, "b", CI_TOKEN, &done);
    eventually("b queued", || app.state.scheduler.queued(&web()) == 1).await;
    let _c = spawn_create(&app, "c", CI_TOKEN, &done);
    eventually("c queued", || app.state.scheduler.queued(&web()) == 2).await;
    b.abort();
    let _ = b.await;
    eventually("b left", || app.state.scheduler.queued(&web()) == 1).await;
    end(&app, &done, "a").await;
    eventually("c admitted", || labels(&done) == ["a", "c"]).await;
    app.state.hooks.idle().await;
    let reasons: Vec<Value> = app
        .audit_of("session.end")
        .iter()
        .map(|e| e["fields"]["detail"]["reason"].clone())
        .collect();
    assert!(reasons.contains(&json!("client_closed")), "{reasons:?}");
    assert_eq!(app.backend.created_count(), 2, "b never got a pod");
}

#[tokio::test]
async fn per_user_soft_limit_is_429_user_limit() {
    let app = TestApp::with_config(
        &yaml_with("    maxSessionsPerUser: 2\n"),
        FakeKnobs::default(),
        FakeProxy::new(Mode::Accept),
    );
    create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let (s, _, body) = app
        .send(
            bearer(req("POST", "/api/v1/sessions"), CI_TOKEN)
                .body(json_body(json!({"team": "web"})))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["code"], "user_limit");
    assert_eq!(
        v["message"],
        "You already have 2 sessions in team web, the per-user limit of 2; end one or wait until one ends."
    );
    create_cdp(&app, OTHER_TOKEN, json!({"team": "web"})).await;
    let (s, _, _) = app
        .send(bearer(ws_pw(), CI_TOKEN).body(Body::empty()).unwrap())
        .await;
    assert_eq!(
        s,
        StatusCode::TOO_MANY_REQUESTS,
        "the limit covers every route"
    );
    assert_eq!(app.backend.created_count(), 3);
}

fn ws_pw() -> axum::http::request::Builder {
    ws("/playwright")
}

#[tokio::test(start_paused = true)]
async fn no_capacity_backs_off_at_the_head_then_succeeds() {
    let knobs = FakeKnobs {
        no_capacity: Some("exceeded quota: faststeer-sessions".into()),
        ..FakeKnobs::default()
    };
    let app = TestApp::with_config(&config_yaml(), knobs, FakeProxy::new(Mode::Accept));
    let done: Done = Arc::new(Mutex::new(Vec::new()));
    let _a = spawn_create(&app, "a", CI_TOKEN, &done);
    eventually("a queued", || app.state.scheduler.queued(&web()) == 1).await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(labels(&done).is_empty());
    app.backend.with_knobs(|k| k.no_capacity = None);
    tokio::time::sleep(Duration::from_secs(11)).await;
    eventually("a admitted", || labels(&done) == ["a"]).await;
    assert_eq!(done.lock().unwrap()[0].1, StatusCode::CREATED);
}

#[tokio::test]
async fn no_capacity_without_a_queue_is_503() {
    let knobs = FakeKnobs {
        no_capacity: Some("exceeded quota".into()),
        ..FakeKnobs::default()
    };
    let app = TestApp::with_config(
        &yaml_with("    queue: {maxLength: 0}\n"),
        knobs,
        FakeProxy::new(Mode::Accept),
    );
    let (s, h, _) = app
        .send(
            bearer(req("POST", "/api/v1/sessions"), CI_TOKEN)
                .body(json_body(json!({"team": "web"})))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(h[header::RETRY_AFTER], "10");
}

#[tokio::test(start_paused = true)]
async fn creates_are_rate_limited_per_principal() {
    let yaml = config_yaml().replace(
        "platform:\n  store: memory",
        "limits: {createsPerSecond: 1, createsBurst: 2}\nplatform:\n  store: memory",
    );
    let app = TestApp::with_config(&yaml, FakeKnobs::default(), FakeProxy::new(Mode::Accept));
    create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let (s, h, body) = app
        .send(
            bearer(req("POST", "/api/v1/sessions"), CI_TOKEN)
                .body(json_body(json!({"team": "web"})))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(h[header::RETRY_AFTER], "1");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["code"], "rate_limited");
    create_cdp(&app, OTHER_TOKEN, json!({"team": "web"})).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    assert_eq!(
        app.backend.list(&SessionFilter::default()).len(),
        4,
        "the refused request created nothing"
    );
}

#[tokio::test(start_paused = true)]
async fn shutdown_answers_queued_requests_503() {
    let app = one_slot(&config_yaml());
    let done: Done = Arc::new(Mutex::new(Vec::new()));
    create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let _b = spawn_create(&app, "b", CI_TOKEN, &done);
    eventually("b queued", || app.state.scheduler.queued(&web()) == 1).await;
    app.state.start_draining();
    eventually("b refused", || labels(&done) == ["b"]).await;
    let d = done.lock().unwrap()[0].clone();
    assert_eq!(d.1, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(d.2["code"], "unavailable");
    assert_eq!(app.state.scheduler.queued(&web()), 0);
}

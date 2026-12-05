use std::time::Duration;

use axum::body::Body;
use axum::http::{StatusCode, header};
use chrono::Utc;
use faststeer_core::backend::{BackendStatus, EgressStatus, SessionBackend, StartFailure};
use faststeer_core::error::UNAUTHORIZED_MESSAGE;
use faststeer_core::ids::TeamName;
use faststeer_core::model::{EndReason, SessionFilter, SessionState};
use faststeer_core::testing::FakeKnobs;
use serde_json::json;

use crate::common::*;

fn accept() -> (std::sync::Arc<FakeProxy>, TestApp) {
    let proxy = FakeProxy::new(Mode::Accept);
    let app = TestApp::new(FakeKnobs::default(), proxy.clone());
    (proxy, app)
}

fn unauthorized_text() -> String {
    format!("FastSteer: {UNAUTHORIZED_MESSAGE}")
}

#[tokio::test]
async fn no_token_is_401_and_creates_nothing() {
    let (proxy, app) = accept();
    let (status, headers, body) = app
        .send(ws("/playwright").body(Body::empty()).unwrap())
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, unauthorized_text());
    assert_eq!(headers[header::CONTENT_TYPE], "text/plain; charset=utf-8");
    assert_eq!(app.backend.created_count(), 0);
    assert!(proxy.calls().is_empty());
}

#[tokio::test]
async fn bad_token_and_cookie_are_401_and_create_nothing() {
    let (proxy, app) = accept();
    let (status, _, body) = app
        .send(
            authed("/playwright", "wrong-token-0123456789")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(
        (status, body),
        (StatusCode::UNAUTHORIZED, unauthorized_text())
    );
    let (status, _, _) = app
        .send(
            ws("/playwright")
                .header(header::COOKIE, "__Host-faststeer_session=abc")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = app
        .send(
            ws("/playwright")
                .header(header::AUTHORIZATION, "Basic Y2k6c2VjcmV0")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(app.backend.created_count(), 0);
    assert!(proxy.calls().is_empty());
    assert!(app.lines.lock().unwrap().is_empty());
}

#[tokio::test]
async fn unsupported_version_is_428_with_the_core_text() {
    let (proxy, app) = accept();
    let (status, _, body) = app
        .send(with_ua(
            authed("/playwright", CI_TOKEN).body(Body::empty()).unwrap(),
            "Playwright/1.64.1 (x64; linux) node/22.12",
        ))
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    assert_eq!(
        body,
        "FastSteer: Playwright client 1.64.1 is not supported.\n\
         Supported Playwright versions: 1.65.\n\
         Install a supported version (npm i -D @playwright/test@1.65) or ask your FastSteer admin to add 1.64."
    );
    assert_eq!(app.backend.created_count(), 0);
    assert!(proxy.calls().is_empty());
}

#[tokio::test]
async fn unknown_version_and_mismatch_are_400() {
    let (_, app) = accept();
    let (status, _, body) = app
        .send(with_ua(
            authed("/playwright", CI_TOKEN).body(Body::empty()).unwrap(),
            "curl/8.11",
        ))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.starts_with(
        "FastSteer: the Playwright version could not be read from the User-Agent header."
    ));
    let (status, _, body) = app
        .send(
            authed("/playwright/1.64", CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.starts_with(
        "FastSteer: the Playwright client is version 1.65, but the path asks for 1.64."
    ));
    let (status, _, body) = app
        .send(
            authed("/playwright/latest", CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("/playwright/<major>.<minor>"), "{body}");
    assert_eq!(app.backend.created_count(), 0);
}

#[tokio::test]
async fn browser_not_allowed_is_403() {
    let (proxy, app) = accept();
    let (status, _, body) = app
        .send(
            authed("/playwright", CI_TOKEN)
                .header("x-playwright-browser", "firefox")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        body,
        "FastSteer: team web does not allow the browser firefox"
    );
    assert_eq!(app.backend.created_count(), 0);
    assert!(proxy.calls().is_empty());
}

#[tokio::test]
async fn no_create_permission_is_403() {
    let (_, app) = accept();
    let (status, _, body) = app
        .send(
            authed("/playwright", VIEWER_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, "FastSteer: you may not create sessions in any team");
    let (status, _, body) = app
        .send(
            authed("/playwright?team=qa", CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, "FastSteer: you may not create sessions in team qa");
    assert_eq!(app.backend.created_count(), 0);
}

#[tokio::test]
async fn plain_http_is_400() {
    let (_, app) = accept();
    let req = axum::http::Request::builder()
        .uri("/playwright")
        .header(header::HOST, "faststeer.example.com")
        .header(header::AUTHORIZATION, format!("Bearer {CI_TOKEN}"))
        .header(header::USER_AGENT, UA_165)
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = app.send(req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body,
        "FastSteer: This endpoint accepts only WebSocket connections from a Playwright client (browserType.connect)."
    );
    assert_eq!(app.backend.created_count(), 0);
}

#[tokio::test]
async fn policy_refusals_are_400_before_create() {
    let (_, app) = accept();
    for (name, value, needle) in [
        (
            "x-faststeer-label",
            "owner=alice",
            "does not allow the label key owner",
        ),
        ("x-faststeer-max-seconds", "999999", "ttl.maxSeconds"),
        ("x-faststeer-max-seconds", "soon", "whole number of seconds"),
        ("x-faststeer-ref", "bad ref!", "ref"),
        (
            "x-playwright-launch-options",
            "[1]",
            "launch options must be a JSON object",
        ),
    ] {
        let (status, _, body) = app
            .send(
                authed("/playwright", CI_TOKEN)
                    .header(name, value)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}");
        assert!(body.contains(needle), "{name}: {body}");
    }
    assert_eq!(app.backend.created_count(), 0);
}

#[tokio::test]
async fn happy_path_proxies_a_filtered_request() {
    let (proxy, app) = accept();
    let (status, _, _) = app
        .send(
            authed("/playwright?ref=ci-4821-w3", CI_TOKEN)
                .header("x-playwright-browser", "chromium")
                .header(
                    "x-playwright-launch-options",
                    r#"{"headless":false,"args":["--remote-debugging-port=1"],"timeout":90000}"#,
                )
                .header("x-faststeer-label", "pipeline=nightly")
                .header("x-faststeer-max-seconds", "600")
                .header(
                    "traceparent",
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(app.backend.created_count(), 1);
    let calls = proxy.calls();
    let (target, conn) = &calls[0];
    assert_eq!(target.addr.port(), 3000);
    assert!(target.addr.ip().to_string().starts_with("198.51.100."));
    assert_eq!(
        target.launch_options.as_deref(),
        Some(r#"{"headless":true,"timeout":60000}"#)
    );
    assert_eq!(target.browser.as_deref(), Some("chromium"));
    assert_eq!(target.expose_network, None);
    assert_eq!(
        target.traceparent.as_deref(),
        Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
    );
    assert_eq!(conn.principal, "ci");
    let rec = app.backend.get(&conn.session).unwrap();
    assert_eq!(rec.state, SessionState::Ready);
    assert!(rec.spec.implicit);
    assert_eq!(rec.spec.team.as_str(), "web");
    assert_eq!(rec.spec.ttl.max, Duration::from_secs(600));
    assert_eq!(rec.spec.client_ref.as_ref().unwrap().as_str(), "ci-4821-w3");
    assert_eq!(rec.spec.user_labels["pipeline"], "nightly");
    assert_eq!(rec.spec.client.as_deref(), Some(UA_165));
    app.state.hooks.idle().await;
    let rec = app.backend.get(&conn.session).unwrap();
    assert_eq!(rec.attached(), 1, "the hooks recorded the attachment");
    let audit = app.audit();
    let actions: Vec<_> = audit
        .iter()
        .map(|v| v["fields"]["action"].as_str().unwrap())
        .collect();
    assert_eq!(
        actions,
        ["session.create", "session.start", "session.attach"]
    );
    let create = &audit[0]["fields"];
    assert_eq!(create["principal"], "ci");
    assert_eq!(create["principalKind"], "token");
    assert_eq!(create["scope"], "web");
    assert_eq!(create["detail"]["droppedLaunchOptions"], json!(["args"]));
    assert_eq!(create["detail"]["implicit"], true);
    assert_eq!(audit[2]["fields"]["detail"]["via"], "playwright");
    assert_eq!(audit[2]["fields"]["detail"]["auth"], "owner");
    for line in app.lines.lock().unwrap().iter() {
        assert!(!line.contains(CI_TOKEN));
    }
}

#[tokio::test]
async fn client_close_ends_the_session() {
    let (proxy, app) = accept();
    let (status, _, _) = app
        .send(
            authed("/playwright/1.65", CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::SWITCHING_PROTOCOLS);
    let id = proxy.calls()[0].1.session.clone();
    proxy.close_client(0);
    eventually("the session end", || app.backend.get(&id).is_none()).await;
    app.state.hooks.idle().await;
    assert_eq!(app.backend.ended_by(&id), Some(None));
    let ended = app.backend.recently_ended(&SessionFilter::default());
    assert_eq!(ended[0].end_reason, Some(EndReason::ClientClosed));
    let audit = app.audit();
    let end = audit
        .iter()
        .find(|v| v["fields"]["action"] == "session.end")
        .unwrap();
    assert_eq!(end["fields"]["detail"]["reason"], "client_closed");
    let detach = audit
        .iter()
        .find(|v| v["fields"]["action"] == "session.detach")
        .unwrap();
    assert_eq!(detach["fields"]["detail"]["bytesIn"], 10);
    assert_eq!(detach["fields"]["detail"]["bytesOut"], 20);
    assert_eq!(app.state.hooks.open_connections(), 0);
}

#[tokio::test(start_paused = true)]
async fn max_ttl_closes_and_ends_with_max_ttl() {
    let (proxy, app) = accept();
    let (status, _, _) = app
        .send(
            authed("/playwright", CI_TOKEN)
                .header("x-faststeer-max-seconds", "30")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::SWITCHING_PROTOCOLS);
    let id = proxy.calls()[0].1.session.clone();
    tokio::time::sleep(Duration::from_secs(31)).await;
    eventually("the session end", || app.backend.get(&id).is_none()).await;
    let ended = app.backend.recently_ended(&SessionFilter::default());
    assert_eq!(ended[0].end_reason, Some(EndReason::MaxTtl));
}

#[tokio::test]
async fn upstream_rejection_is_passed_through_and_ends_the_session() {
    let proxy = FakeProxy::new(Mode::Reject(428, "upstream refusal"));
    let app = TestApp::new(FakeKnobs::default(), proxy.clone());
    let (status, _, body) = app
        .send(authed("/playwright", CI_TOKEN).body(Body::empty()).unwrap())
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    assert_eq!(body, "upstream refusal");
    let id = proxy.calls()[0].1.session.clone();
    app.state.hooks.idle().await;
    assert!(app.backend.get(&id).is_none());
    let ended = app.backend.recently_ended(&SessionFilter::default());
    assert_eq!(ended[0].end_reason, Some(EndReason::UpstreamRejected));
}

#[tokio::test]
async fn team_at_its_limit_without_a_queue_is_429_queue_full() {
    let proxy = FakeProxy::new(Mode::Accept);
    let mut knobs = FakeKnobs::default();
    knobs.slots.insert(TeamName::parse("web").unwrap(), 0);
    let app = TestApp::with_config(
        &yaml_with("    queue: {maxLength: 0}\n"),
        knobs,
        proxy.clone(),
    );
    let (status, headers, body) = app
        .send(authed("/playwright", CI_TOKEN).body(Body::empty()).unwrap())
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(headers[header::RETRY_AFTER], "5");
    assert_eq!(
        body,
        "FastSteer: Team web is at its limit of 2 sessions; try again when one of them ends."
    );
    assert!(proxy.calls().is_empty());
}

#[tokio::test]
async fn startup_failure_is_502_and_audited() {
    let proxy = FakeProxy::new(Mode::Accept);
    let mut knobs = FakeKnobs::default();
    knobs.start_failures.push_back(StartFailure {
        reason: EndReason::ImagePull,
        message: "Back-off pulling image".into(),
    });
    let app = TestApp::new(knobs, proxy.clone());
    let (status, _, body) = app
        .send(authed("/playwright", CI_TOKEN).body(Body::empty()).unwrap())
        .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(
        body,
        "FastSteer: The browser session failed to start (image_pull)."
    );
    assert!(proxy.calls().is_empty());
    app.state.hooks.idle().await;
    let audit = app.audit();
    let end = audit
        .iter()
        .find(|v| v["fields"]["action"] == "session.end")
        .unwrap();
    assert_eq!(end["fields"]["detail"]["reason"], "image_pull");
    assert_eq!(end["fields"]["detail"]["message"], "Back-off pulling image");
}

#[tokio::test]
async fn egress_not_enforced_is_503_before_create() {
    let (proxy, app) = accept();
    let now = Utc::now();
    app.backend.set_status(BackendStatus {
        cache_synced: true,
        last_api_contact: Some(now),
        egress: EgressStatus::NotEnforced {
            checked_at: now,
            reachable: vec!["169.254.169.254:80".into()],
        },
        prepull: vec![],
        warm: vec![],
    });
    let (status, _, body) = app
        .send(authed("/playwright", CI_TOKEN).body(Body::empty()).unwrap())
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.starts_with("FastSteer: New sessions are refused because the egress check"));
    assert_eq!(app.backend.created_count(), 0);
    assert!(proxy.calls().is_empty());
}

#[tokio::test(start_paused = true)]
async fn client_gone_while_starting_ends_the_session() {
    let proxy = FakeProxy::new(Mode::Accept);
    let knobs = FakeKnobs {
        ready_delay: Duration::from_secs(20),
        ..FakeKnobs::default()
    };
    let app = TestApp::new(knobs, proxy.clone());
    let router = app.router.clone();
    let task = tokio::spawn(async move {
        use tower::ServiceExt;
        let _ = router
            .oneshot(authed("/playwright", CI_TOKEN).body(Body::empty()).unwrap())
            .await;
    });
    eventually("the create call", || app.backend.created_count() == 1).await;
    task.abort();
    let _ = task.await;
    eventually("the session end", || {
        app.backend.list(&SessionFilter::default()).is_empty()
    })
    .await;
    app.state.hooks.idle().await;
    let ended = app.backend.recently_ended(&SessionFilter::default());
    assert_eq!(ended[0].end_reason, Some(EndReason::ClientClosed));
    assert!(proxy.calls().is_empty());
}

#[tokio::test]
async fn shutdown_refuses_new_connections() {
    let (_, app) = accept();
    app.state.start_draining();
    let (status, headers, body) = app
        .send(authed("/playwright", CI_TOKEN).body(Body::empty()).unwrap())
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(headers[header::RETRY_AFTER], "1");
    assert_eq!(
        body,
        "FastSteer: This FastSteer replica is shutting down; connect again."
    );
    assert_eq!(app.backend.created_count(), 0);
}

#[tokio::test]
async fn shutdown_ends_open_sessions_with_shutdown() {
    let (proxy, app) = accept();
    let (status, _, _) = app
        .send(authed("/playwright", CI_TOKEN).body(Body::empty()).unwrap())
        .await;
    assert_eq!(status, StatusCode::SWITCHING_PROTOCOLS);
    let id = proxy.calls()[0].1.session.clone();
    app.state.hooks.request_end_all(EndReason::Shutdown);
    app.state.shutdown.cancel();
    eventually("the session end", || app.backend.get(&id).is_none()).await;
    let ended = app.backend.recently_ended(&SessionFilter::default());
    assert_eq!(ended[0].end_reason, Some(EndReason::Shutdown));
}

#[tokio::test]
async fn expose_network_follows_the_team_policy() {
    let (proxy, app) = accept();
    let (status, _, _) = app
        .send(
            authed("/playwright", CI_TOKEN)
                .header("x-playwright-proxy", "<loopback>")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        proxy.calls()[0].0.expose_network.as_deref(),
        Some("<loopback>")
    );
    app.state.hooks.idle().await;
    let audit = app.audit();
    let e = audit
        .iter()
        .find(|v| v["fields"]["action"] == "playwright.expose_network")
        .unwrap();
    assert_eq!(e["fields"]["detail"]["value"], "<loopback>");

    let yaml = config_yaml().replace(
        "    userLabels: [pipeline]\n",
        "    userLabels: [pipeline]\n    allowExposeNetwork: false\n",
    );
    let proxy = FakeProxy::new(Mode::Accept);
    let app = TestApp::with_config(&yaml, FakeKnobs::default(), proxy.clone());
    let (status, _, body) = app
        .send(
            authed("/playwright?proxy=%3Cloopback%3E", CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        body,
        "FastSteer: team web does not allow exposeNetwork (x-playwright-proxy)"
    );
    assert_eq!(app.backend.created_count(), 0);
}

#[tokio::test]
async fn header_and_query_must_agree_and_the_browser_is_explicit() {
    let (proxy, app) = accept();
    let (status, _, body) = app
        .send(
            authed("/playwright?browser=firefox", CI_TOKEN)
                .header("x-playwright-browser", "chromium")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body,
        "FastSteer: the browser query parameter and the x-playwright-browser header differ; send one of them"
    );
    let (status, _, _) = app
        .send(
            authed("/playwright?launch-options=%7B%7D", CI_TOKEN)
                .header("x-playwright-launch-options", r#"{"headless":false}"#)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(app.backend.created_count(), 0);

    let (status, _, _) = app
        .send(authed("/playwright", CI_TOKEN).body(Body::empty()).unwrap())
        .await;
    assert_eq!(status, StatusCode::SWITCHING_PROTOCOLS);
    let (target, _) = &proxy.calls()[0];
    assert_eq!(target.browser.as_deref(), Some("chromium"));
    assert_eq!(target.launch_options, None);
}

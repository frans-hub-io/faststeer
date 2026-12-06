//! CDP routes with the fake CDP proxy: implicit `/cdp`, `/cdp/{id}/...` with the session token
//! in a header, in `Authorization`, in the path, and the owner's principal auth.

use axum::body::Body;
use axum::http::{StatusCode, header};
use faststeer_core::backend::SessionBackend;
use faststeer_core::hooks::ConnKind;
use faststeer_core::ids::{SessionId, TeamName};
use faststeer_core::model::{EndReason, SessionFilter, SessionState};
use faststeer_core::testing::FakeKnobs;
use faststeer_server::cdp_proxy::{JsonEndpoint, WsPath};
use serde_json::json;

use crate::common::*;

fn ws_req(path: &str) -> axum::http::request::Builder {
    req("GET", path)
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-version", "13")
}

#[tokio::test]
async fn implicit_cdp_session_lives_as_long_as_its_socket() {
    let app = TestApp::basic();
    let (s, _, body) = app
        .send(
            bearer(ws_req("/cdp?ref=agent-1"), CI_TOKEN)
                .header("x-faststeer-team", "web")
                .header(header::USER_AGENT, "browser-use/1.0")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::SWITCHING_PROTOCOLS, "{body}");
    let calls = app.cdp.ws();
    let (path, target, conn) = &calls[0];
    assert_eq!(*path, WsPath::Browser);
    assert_eq!(conn.kind, ConnKind::CdpBrowser);
    assert_eq!(target.addr.port(), faststeer_core::model::CDP_PORT);
    assert_eq!(target.addr.port(), 6000);
    assert_eq!(
        target.ws_base,
        format!("wss://faststeer.example.com/cdp/{}", conn.session)
    );
    let rec = app.backend.get(&conn.session).unwrap();
    assert!(rec.spec.implicit);
    assert_eq!(rec.token_sha256, None);
    assert_eq!(rec.spec.client_ref.as_ref().unwrap().as_str(), "agent-1");
    let id = conn.session.clone();
    app.cdp.close_client(0);
    eventually("the session end", || app.backend.get(&id).is_none()).await;
    app.state.hooks.idle().await;
    let ended = app.backend.recently_ended(&SessionFilter::default());
    assert_eq!(ended[0].end_reason, Some(EndReason::ClientClosed));
    assert_eq!(
        app.actions(),
        [
            "session.create",
            "session.start",
            "session.attach",
            "session.detach",
            "session.end"
        ]
    );
}

#[tokio::test]
async fn implicit_cdp_needs_the_authorization_header_and_creates_nothing_otherwise() {
    let app = TestApp::basic();
    let (s, _, body) = app.send(ws_req("/cdp").body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(
        body,
        format!("FastSteer: {}", faststeer_core::error::UNAUTHORIZED_MESSAGE)
    );
    let (s, _, _) = app
        .send(
            ws_req("/cdp")
                .header(header::COOKIE, "__Host-franshub_session=abc")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(
        s,
        StatusCode::UNAUTHORIZED,
        "a cookie never opens a browser socket"
    );
    let (s, _, _) = app
        .send(
            bearer(req("GET", "/cdp"), CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "plain HTTP");
    let (s, _, _) = app
        .send(
            bearer(ws_req("/cdp"), VIEWER_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "no sessions:create");
    assert_eq!(app.backend.created_count(), 0);
    assert!(app.cdp.ws().is_empty());
}

#[tokio::test]
async fn explicit_session_json_with_header_token_bearer_token_and_owner() {
    let app = TestApp::basic();
    let (id, token, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let path = format!("/cdp/{id}/json/version");
    let (s, _, body) = app
        .send(
            req("GET", &path)
                .header("x-faststeer-session-token", &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert!(body.contains(&format!(
        "wss://faststeer.example.com/cdp/{id}/devtools/browser"
    )));
    assert!(
        !body.contains(&token),
        "header auth keeps the token out of the URLs"
    );
    let (s, _, _) = app
        .send(
            bearer(req("GET", &path), &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = app
        .send(
            bearer(req("GET", &path), CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "the owner with principal auth");
    let json = app.cdp.json();
    assert_eq!(json.len(), 3);
    assert_eq!(json[0].0, JsonEndpoint::Version);
    assert_eq!(
        json[0].2.auth,
        faststeer_core::audit::AttachAuth::SessionToken
    );
    assert_eq!(json[0].2.principal, id);
    assert_eq!(json[2].2.auth, faststeer_core::audit::AttachAuth::Owner);
    assert_eq!(json[2].2.principal, "ci");
    for (p, want) in [
        ("json", JsonEndpoint::List),
        ("json/list", JsonEndpoint::List),
        ("json/protocol", JsonEndpoint::Protocol),
    ] {
        let (s, _, _) = app
            .send(
                bearer(req("GET", &format!("/cdp/{id}/{p}")), &token)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{p}");
        assert_eq!(app.cdp.json().last().unwrap().0, want);
    }
    let (s, _, _) = app
        .send(
            bearer(
                req("PUT", &format!("/cdp/{id}/json/new?https://example.com/")),
                &token,
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        app.cdp.json().last().unwrap().0,
        JsonEndpoint::New("https://example.com/".into())
    );
    let (s, h, _) = app
        .send(
            bearer(
                req("GET", &format!("/cdp/{id}/json/new?https://example.com/")),
                &token,
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(h[header::ALLOW], "PUT");
    let (s, _, body) = app
        .send(
            bearer(req("GET", &format!("/cdp/{id}/metrics")), &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(app.backend.created_count(), 1, "discovery creates nothing");
}

#[tokio::test]
async fn path_token_works_and_keeps_the_token_in_rewritten_urls() {
    let app = TestApp::basic();
    let (id, token, created) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let http = created["urls"]["cdpHttp"].as_str().unwrap();
    let path = http.trim_start_matches("https://faststeer.example.com");
    let (s, _, body) = app
        .send(
            req("GET", &format!("{path}/json/version"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert!(body.contains(&format!(
        "wss://faststeer.example.com/cdp/{id}/t/{token}/devtools/browser"
    )));
    let (_, target, conn) = app.cdp.json()[0].clone();
    assert_eq!(conn.auth, faststeer_core::audit::AttachAuth::PathToken);
    assert!(target.ws_base.ends_with(&format!("/t/{token}")));
    let (s, _, _) = app
        .send(
            ws_req(&format!("{path}/devtools/browser"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::SWITCHING_PROTOCOLS);
    let (s, _, _) = app
        .send(
            ws_req(&format!(
                "{path}/devtools/page/ABCDEF0123456789ABCDEF0123456789"
            ))
            .body(Body::empty())
            .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::SWITCHING_PROTOCOLS);
    let ws = app.cdp.ws();
    assert_eq!(ws[0].0, WsPath::Browser);
    assert!(matches!(ws[1].0, WsPath::Page(_)));
    assert_eq!(ws[1].2.kind, ConnKind::CdpPage);
    app.state.hooks.idle().await;
    let rec = app.backend.get(&SessionId::parse(&id).unwrap()).unwrap();
    assert_eq!(rec.attached(), 2);
    let attach = app.audit_of("session.attach");
    assert_eq!(attach[0]["fields"]["detail"]["auth"], "path-token");
}

#[tokio::test]
async fn ending_a_session_closes_its_connections() {
    let app = TestApp::basic();
    let (id, token, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let (s, _, _) = app
        .send(
            bearer(ws_req(&format!("/cdp/{id}/devtools/browser")), &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::SWITCHING_PROTOCOLS);
    eventually("the attachment", || app.state.hooks.open_connections() == 1).await;
    let (s, _, _) = app
        .send(
            bearer(req("DELETE", &format!("/api/v1/sessions/{id}")), CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    eventually("the connection close", || {
        app.state.hooks.open_connections() == 0
    })
    .await;
    app.state.hooks.idle().await;
    assert_eq!(app.audit_of("session.detach").len(), 1);
    assert_eq!(
        app.audit_of("session.end").len(),
        1,
        "one end, not one per connection"
    );
}

#[tokio::test]
async fn attach_checks_state_kind_and_connection_limit() {
    let yaml = config_yaml().replace(
        "cdp:\n  image:",
        "cdp:\n  maxControlConnections: 1\n  image:",
    );
    let app = TestApp::with_config(&yaml, FakeKnobs::default(), FakeProxy::new(Mode::Accept));
    let (id, token, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let browser = format!("/cdp/{id}/devtools/browser");
    let (s, _, _) = app
        .send(
            bearer(ws_req(&browser), &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::SWITCHING_PROTOCOLS);
    app.state.hooks.idle().await;
    let (s, _, body) = app
        .send(
            bearer(ws_req(&browser), &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(
        body,
        "FastSteer: The session already has 1 control connections, the limit."
    );
    let (s, _, _) = app
        .send(
            bearer(req("GET", &browser), &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "plain HTTP on a socket route");

    let (s, _, _) = app
        .send(
            bearer(ws_req("/playwright"), CI_TOKEN)
                .header(header::USER_AGENT, UA_165)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::SWITCHING_PROTOCOLS);
    let pw = app
        .backend
        .list(&SessionFilter::default())
        .into_iter()
        .find(|r| r.spec.kind == faststeer_core::model::SessionKind::Playwright)
        .unwrap();
    let (s, _, body) = app
        .send(
            bearer(
                req("GET", &format!("/cdp/{}/json/version", pw.spec.id)),
                CI_TOKEN,
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn attach_before_ready_is_409() {
    let mut knobs = FakeKnobs::default();
    knobs.slots.insert(TeamName::parse("web").unwrap(), 0);
    let app = TestApp::with_config(&config_yaml(), knobs, FakeProxy::new(Mode::Accept));
    let (_, _, body) = app
        .send(
            bearer(req("POST", "/api/v1/sessions"), CI_TOKEN)
                .body(json_body(json!({"team": "web", "wait": false})))
                .unwrap(),
        )
        .await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let id = v["session"]["id"].as_str().unwrap();
    let token = v["token"].as_str().unwrap();
    let (s, _, body) = app
        .send(
            bearer(req("GET", &format!("/cdp/{id}/json/version")), token)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        body,
        "FastSteer: The session is not ready yet; try again in a moment."
    );
}

#[tokio::test]
async fn browser_not_answering_fails_the_start() {
    let app = TestApp::basic();
    *app.cdp.ready.lock().unwrap() = Err("no answer from /json/version".into());
    let (s, _, body) = app
        .send(
            bearer(req("POST", "/api/v1/sessions"), CI_TOKEN)
                .body(json_body(json!({"team": "web"})))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["code"], "startup_failed");
    assert_eq!(v["details"]["reason"], "startup_failed");
    app.state.hooks.idle().await;
    assert!(app.backend.list(&SessionFilter::default()).is_empty());
    let ended = app.backend.recently_ended(&SessionFilter::default());
    assert_eq!(ended[0].end_reason, Some(EndReason::StartupFailed));
    assert_eq!(ended[0].state, SessionState::Ended);
}

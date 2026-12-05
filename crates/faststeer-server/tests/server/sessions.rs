//! REST: `/api/v1/sessions*` and `/api/v1/teams`.

use std::time::Duration;

use axum::body::Body;
use axum::http::{StatusCode, header};
use faststeer_core::backend::SessionBackend;
use faststeer_core::ids::{SessionId, TeamName};
use faststeer_core::model::{EndReason, SessionFilter};
use faststeer_core::testing::FakeKnobs;
use serde_json::{Value, json};

use crate::common::*;

fn parse(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or_else(|_| panic!("not JSON: {body}"))
}

#[tokio::test]
async fn create_returns_a_ready_cdp_session_with_its_token_once() {
    let app = TestApp::basic();
    let (status, headers, body) = app
        .send(
            bearer(req("POST", "/api/v1/sessions"), CI_TOKEN)
                .header(
                    "traceparent",
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                )
                .header(header::USER_AGENT, "puppeteer/25.18.0")
                .body(json_body(json!({
                    "team": "web",
                    "ttl": {"idleSeconds": 120, "maxSeconds": 900},
                    "ref": "agent-run-77",
                    "labels": {"pipeline": "nightly"}
                })))
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    let v = parse(&body);
    let id = v["session"]["id"].as_str().unwrap();
    let token = v["token"].as_str().unwrap();
    assert!(token.starts_with("fss_") && token.len() == 47);
    assert_eq!(v["session"]["kind"], "cdp");
    assert_eq!(v["session"]["state"], "ready");
    assert_eq!(
        v["session"]["owner"],
        json!({"name": "ci", "kind": "token"})
    );
    assert_eq!(v["session"]["ref"], "agent-run-77");
    assert_eq!(
        v["session"]["ttl"],
        json!({"idleSeconds": 120, "maxSeconds": 900})
    );
    assert_eq!(v["session"]["version"], "159");
    assert_eq!(v["session"]["client"], "puppeteer/25.18.0");
    assert_eq!(
        v["urls"],
        json!({
            "cdpWebSocket": format!("wss://faststeer.example.com/cdp/{id}/t/{token}/devtools/browser"),
            "cdpHttp": format!("https://faststeer.example.com/cdp/{id}/t/{token}"),
            "cdpWebSocketHeaderAuth": format!("wss://faststeer.example.com/cdp/{id}/devtools/browser"),
            "view": format!("https://faststeer.example.com/sessions/{id}"),
        })
    );
    let rec = app.backend.get(&SessionId::parse(id).unwrap()).unwrap();
    assert!(!rec.spec.implicit);
    assert_eq!(
        rec.token_sha256.as_deref(),
        Some(
            faststeer_core::ids::SessionToken::parse(token)
                .unwrap()
                .sha256_hex()
                .as_str()
        )
    );
    assert_eq!(
        rec.spec.traceparent.as_deref(),
        Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
    );
    app.state.hooks.idle().await;
    assert_eq!(app.actions(), ["session.create", "session.start"]);
    let (_, _, again) = app
        .send(
            bearer(req("GET", &format!("/api/v1/sessions/{id}")), CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert!(
        !again.contains(token),
        "the token is shown only at creation"
    );
    for line in app.lines.lock().unwrap().iter() {
        assert!(!line.contains(token));
    }
}

#[tokio::test]
async fn create_without_wait_is_202_queued_and_visible() {
    let mut knobs = FakeKnobs::default();
    knobs.slots.insert(TeamName::parse("web").unwrap(), 0);
    let app = TestApp::with_config(&config_yaml(), knobs, FakeProxy::new(Mode::Accept));
    let (status, _, body) = app
        .send(
            bearer(req("POST", "/api/v1/sessions"), CI_TOKEN)
                .body(json_body(json!({"team": "web", "wait": false})))
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let v = parse(&body);
    assert_eq!(v["session"]["state"], "queued");
    let id = v["session"]["id"].as_str().unwrap().to_string();
    let token = v["token"].as_str().unwrap().to_string();
    let (status, _, body) = app
        .send(
            req("GET", &format!("/api/v1/sessions/{id}"))
                .header("x-faststeer-session-token", &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(parse(&body)["state"], "queued");
    app.backend.with_knobs(|k| {
        k.slots.insert(TeamName::parse("web").unwrap(), 1);
    });
    eventually("the session start", || {
        app.backend.get(&SessionId::parse(&id).unwrap()).is_some()
    })
    .await;
    let (status, _, body) = app
        .send(
            bearer(req("GET", &format!("/api/v1/sessions/{id}")), CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(parse(&body)["state"], "queued");
}

#[tokio::test]
async fn queued_session_can_be_deleted() {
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
    let id = parse(&body)["session"]["id"].as_str().unwrap().to_string();
    eventually("the queue", || {
        app.state.scheduler.queued(&TeamName::parse("web").unwrap()) == 1
    })
    .await;
    let (status, _, _) = app
        .send(
            bearer(req("DELETE", &format!("/api/v1/sessions/{id}")), CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    eventually("the queue to empty", || {
        app.state.scheduler.queued(&TeamName::parse("web").unwrap()) == 0
    })
    .await;
    app.state.hooks.idle().await;
    let end = &app.audit_of("session.end")[0];
    assert_eq!(end["fields"]["detail"]["reason"], "ended_by_user");
    assert_eq!(app.backend.created_count(), 0);
}

#[tokio::test]
async fn create_input_is_checked_before_anything_is_created() {
    let app = TestApp::with_config(
        &two_teams(),
        FakeKnobs::default(),
        FakeProxy::new(Mode::Accept),
    );
    let cases: Vec<(Value, StatusCode, &str, Option<&str>)> = vec![
        (
            json!({"team": "web", "kind": "playwright"}),
            StatusCode::BAD_REQUEST,
            "bad_request",
            Some("kind"),
        ),
        (
            json!({"team": "web", "browser": "firefox"}),
            StatusCode::BAD_REQUEST,
            "bad_request",
            Some("browser"),
        ),
        (
            json!({"team": "web", "ttl": {"maxSeconds": 90000}}),
            StatusCode::BAD_REQUEST,
            "bad_request",
            Some("ttl.maxSeconds"),
        ),
        (
            json!({"team": "web", "labels": {"owner": "x"}}),
            StatusCode::BAD_REQUEST,
            "bad_request",
            Some("labels.owner"),
        ),
        (
            json!({"team": "web", "labels": {"faststeer.franshub.io/team": "x"}}),
            StatusCode::BAD_REQUEST,
            "bad_request",
            None,
        ),
        (
            json!({"team": "web", "ref": "bad ref"}),
            StatusCode::BAD_REQUEST,
            "bad_request",
            Some("ref"),
        ),
        (
            json!({"team": "web", "image": "evil"}),
            StatusCode::BAD_REQUEST,
            "bad_request",
            Some("image"),
        ),
        (
            json!({"team": "web", "waitSeconds": 601}),
            StatusCode::BAD_REQUEST,
            "bad_request",
            Some("waitSeconds"),
        ),
        (json!({}), StatusCode::BAD_REQUEST, "team_required", None),
        (
            json!({"team": "nope"}),
            StatusCode::FORBIDDEN,
            "forbidden",
            None,
        ),
    ];
    for (body, status, code, field) in cases {
        let (s, _, text) = app
            .send(
                bearer(req("POST", "/api/v1/sessions"), CI_TOKEN)
                    .body(json_body(body.clone()))
                    .unwrap(),
            )
            .await;
        assert_eq!(s, status, "{body}: {text}");
        let v = parse(&text);
        assert_eq!(v["code"], code, "{body}: {text}");
        if let Some(f) = field {
            assert_eq!(v["details"]["field"], f, "{body}: {text}");
        }
    }
    let deep = (0..20).fold(json!(1), |v, _| json!([v]));
    let (s, _, text) = app
        .send(
            bearer(req("POST", "/api/v1/sessions"), CI_TOKEN)
                .body(json_body(json!({"team": "web", "labels": {"x": deep}})))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{text}");
    assert!(text.contains("nesting depth"));
    let big = format!("{{\"team\":\"web\",\"ref\":\"{}\"}}", "a".repeat(17_000));
    let (s, _, text) = app
        .send(
            bearer(req("POST", "/api/v1/sessions"), CI_TOKEN)
                .body(Body::from(big))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(parse(&text)["details"]["limit"], 16384);
    assert_eq!(app.backend.created_count(), 0);
}

#[tokio::test]
async fn create_needs_credentials_and_sessions_create() {
    let app = TestApp::basic();
    let (s, h, text) = app
        .send(
            req("POST", "/api/v1/sessions")
                .body(json_body(json!({"team": "web"})))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(h[header::WWW_AUTHENTICATE], "Bearer");
    assert_eq!(parse(&text)["code"], "unauthorized");
    let (s, _, _) = app
        .send(
            bearer(req("POST", "/api/v1/sessions"), VIEWER_TOKEN)
                .body(json_body(json!({"team": "web"})))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(app.backend.created_count(), 0);
}

#[tokio::test]
async fn list_pages_filters_and_scopes_by_team() {
    let app = TestApp::with_config(
        &two_teams(),
        FakeKnobs::default(),
        FakeProxy::new(Mode::Accept),
    );
    let data_user = app.scoped_token("data-user", "user", "data").await;
    let mut web = Vec::new();
    for _ in 0..2 {
        web.push(create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await.0);
    }
    let (data_id, _, _) = create_cdp(&app, &data_user, json!({"team": "data"})).await;
    let (_, _, text) = app
        .send(
            bearer(req("GET", "/api/v1/sessions?limit=2"), ADMIN_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    let v = parse(&text);
    assert_eq!(v["items"].as_array().unwrap().len(), 2);
    let next = v["next"].as_str().unwrap().to_string();
    let (_, _, text) = app
        .send(
            bearer(
                req("GET", &format!("/api/v1/sessions?limit=2&after={next}")),
                ADMIN_TOKEN,
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await;
    let v = parse(&text);
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    assert_eq!(v["next"], Value::Null);

    let (_, _, text) = app
        .send(
            bearer(req("GET", "/api/v1/sessions"), &data_user)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(parse_ids(&text), std::slice::from_ref(&data_id));
    let (s, _, text) = app
        .send(
            bearer(req("GET", "/api/v1/sessions?team=web"), &data_user)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{text}");

    let (_, _, text) = app
        .send(
            bearer(
                req(
                    "GET",
                    "/api/v1/sessions?owner=me&kind=cdp&state=ready&team=web",
                ),
                CI_TOKEN,
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await;
    let mut ids = parse_ids(&text);
    ids.sort();
    let mut want = web.clone();
    want.sort();
    assert_eq!(ids, want);
    for (q, field) in [
        ("limit=x", "limit"),
        ("state=gone", "state"),
        ("owner=bob", "owner"),
        ("after=zzz", "after"),
        ("kind=webdriver", "kind"),
    ] {
        let (s, _, text) = app
            .send(
                bearer(req("GET", &format!("/api/v1/sessions?{q}")), CI_TOKEN)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{q}");
        assert_eq!(parse(&text)["details"]["field"], field);
    }
    let (_, _, text) = app
        .send(
            bearer(req("GET", "/api/v1/sessions?limit=100000"), ADMIN_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(parse(&text)["items"].as_array().unwrap().len(), 3);

    app.backend
        .end(
            &SessionId::parse(&web[0]).unwrap(),
            EndReason::EndedByUser,
            None,
        )
        .await
        .unwrap();
    let (_, _, text) = app
        .send(
            bearer(req("GET", "/api/v1/sessions?ended=true"), CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(parse_ids(&text), &web[..1]);
}

fn parse_ids(text: &str) -> Vec<String> {
    let v: Value = serde_json::from_str(text).unwrap();
    v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn get_follows_the_access_table() {
    let app = TestApp::with_config(
        &two_teams(),
        FakeKnobs::default(),
        FakeProxy::new(Mode::Accept),
    );
    let data_user = app.scoped_token("data-user", "user", "data").await;
    let (id, token, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let path = format!("/api/v1/sessions/{id}");
    for t in [CI_TOKEN, VIEWER_TOKEN, ADMIN_TOKEN, LEAD_TOKEN] {
        let (s, _, text) = app
            .send(bearer(req("GET", &path), t).body(Body::empty()).unwrap())
            .await;
        assert_eq!(s, StatusCode::OK, "{t}: {text}");
        assert_eq!(parse(&text)["id"], id.as_str());
    }
    let (s, _, _) = app
        .send(
            bearer(req("GET", &path), &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "bearer session token");
    let (s, _, _) = app
        .send(
            req("GET", &path)
                .header("x-faststeer-session-token", &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "header session token");
    let (s, _, text) = app
        .send(
            bearer(req("GET", &path), &data_user)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(
        parse(&text),
        json!({"code": "not_found", "message": "No such session."})
    );
    let unknown = SessionId::generate();
    let (s, _, text2) = app
        .send(
            bearer(
                req("GET", &format!("/api/v1/sessions/{unknown}")),
                &data_user,
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(text, text2, "an invisible session looks like a missing one");
}

#[tokio::test]
async fn delete_follows_the_access_table() {
    let app = TestApp::basic();
    let (a, token_a, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let (b, _, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let (c, _, _) = create_cdp(&app, OTHER_TOKEN, json!({"team": "web"})).await;
    let del = |id: &str| req("DELETE", &format!("/api/v1/sessions/{id}"));
    let (s, _, _) = app
        .send(bearer(del(&a), VIEWER_TOKEN).body(Body::empty()).unwrap())
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "sessions:read cannot end");
    let (s, _, _) = app
        .send(bearer(del(&a), OTHER_TOKEN).body(Body::empty()).unwrap())
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "a teammate without sessions:end");
    let (s, _, _) = app
        .send(
            del(&a)
                .header("x-faststeer-session-token", &token_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::ACCEPTED, "the token holder");
    let (s, _, _) = app
        .send(bearer(del(&b), CI_TOKEN).body(Body::empty()).unwrap())
        .await;
    assert_eq!(s, StatusCode::ACCEPTED, "the owner");
    let (s, _, _) = app
        .send(bearer(del(&c), LEAD_TOKEN).body(Body::empty()).unwrap())
        .await;
    assert_eq!(s, StatusCode::ACCEPTED, "sessions:end");
    app.state.hooks.idle().await;
    let reasons: Vec<_> = app
        .backend
        .recently_ended(&SessionFilter::default())
        .iter()
        .map(|r| (r.spec.id.to_string(), r.end_reason))
        .collect();
    assert!(reasons.contains(&(a.clone(), Some(EndReason::EndedByUser))));
    assert!(reasons.contains(&(b.clone(), Some(EndReason::EndedByUser))));
    assert!(reasons.contains(&(c.clone(), Some(EndReason::EndedByAdmin))));
    assert_eq!(
        app.backend
            .ended_by(&SessionId::parse(&c).unwrap())
            .unwrap()
            .unwrap()
            .name,
        "lead"
    );
    let (s, _, _) = app
        .send(bearer(del(&b), CI_TOKEN).body(Body::empty()).unwrap())
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "already ended");
    let (s, _, _) = app
        .send(
            del(&a)
                .header("x-faststeer-session-token", &token_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "a token dies with its session");
    let ends = app.audit_of("session.end");
    assert_eq!(ends.len(), 3);
    assert!(
        ends.iter()
            .any(|e| e["fields"]["detail"]["endedBy"] == "lead")
    );
}

#[tokio::test]
async fn token_rotation_invalidates_the_old_token() {
    let app = TestApp::basic();
    let (id, old, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let path = format!("/api/v1/sessions/{id}/token");
    let (s, _, _) = app
        .send(
            req("POST", &path)
                .header("x-faststeer-session-token", &old)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "a token cannot rotate itself");
    let (s, _, _) = app
        .send(
            bearer(req("POST", &path), VIEWER_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, h, text) = app
        .send(
            bearer(req("POST", &path), CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{text}");
    assert_eq!(h[header::CACHE_CONTROL], "no-store");
    let v = parse(&text);
    let new = v["token"].as_str().unwrap().to_string();
    assert_ne!(new, old);
    assert!(v["urls"]["cdpWebSocket"].as_str().unwrap().contains(&new));
    let get = |t: &str| {
        req("GET", &format!("/api/v1/sessions/{id}"))
            .header("x-faststeer-session-token", t)
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(app.send(get(&old)).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(app.send(get(&new)).await.0, StatusCode::OK);
    let (s, _, _) = app
        .send(
            bearer(req("POST", &path), LEAD_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "only the owner may rotate (S1-01)"
    );
    assert_eq!(app.send(get(&new)).await.0, StatusCode::OK);
    app.state.hooks.idle().await;
    assert_eq!(app.audit_of("session.token.rotate").len(), 1);
}

#[tokio::test]
async fn teams_show_usage_for_readable_teams() {
    let mut knobs = FakeKnobs::default();
    knobs.slots.insert(TeamName::parse("web").unwrap(), 1);
    let app = TestApp::with_config(&two_teams(), knobs, FakeProxy::new(Mode::Accept));
    let data_user = app.scoped_token("data-user", "user", "data").await;
    create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let router = app.router.clone();
    let waiting = tokio::spawn(async move {
        use tower::ServiceExt;
        let _ = router
            .oneshot(
                bearer(req("POST", "/api/v1/sessions"), CI_TOKEN)
                    .body(json_body(json!({"team": "web"})))
                    .unwrap(),
            )
            .await;
    });
    eventually("the queue", || {
        app.state.scheduler.queued(&TeamName::parse("web").unwrap()) == 1
    })
    .await;
    let (s, _, text) = app
        .send(
            bearer(req("GET", "/api/v1/teams"), CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let v = parse(&text);
    let web = &v["items"][0];
    assert_eq!(web["name"], "web");
    assert_eq!(web["active"], 1);
    assert_eq!(web["limit"], 2);
    assert_eq!(web["queued"], 1);
    assert_eq!(web["kinds"], json!(["playwright", "cdp"]));
    assert_eq!(web["browsers"], json!(["chromium"]));
    assert_eq!(
        web["queue"],
        json!({"maxLength": 100, "maxWaitSeconds": 120})
    );
    assert_eq!(web["ttl"]["maxMaxSeconds"], 86400);
    assert_eq!(web["egress"]["internet"], true);
    assert_eq!(v["items"].as_array().unwrap().len(), 2);
    let (_, _, text) = app
        .send(
            bearer(req("GET", "/api/v1/teams"), &data_user)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    let names: Vec<_> = parse(&text)["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].clone())
        .collect();
    assert_eq!(names, [json!("data")]);
    waiting.abort();
    let _ = tokio::time::timeout(Duration::from_secs(1), waiting).await;
}

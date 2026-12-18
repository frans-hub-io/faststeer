//! Negative tests of `20-requirements.md` §8 that the server covers, named by their ids.

use axum::body::Body;
use axum::http::{StatusCode, header};
use faststeer_core::backend::SessionBackend;
use faststeer_core::error::UNAUTHORIZED_MESSAGE;
use faststeer_core::ids::{SessionId, SessionToken};
use faststeer_core::model::SessionFilter;
use faststeer_core::testing::FakeKnobs;
use serde_json::{Value, json};

use crate::common::*;

fn ws_req(path: &str) -> axum::http::request::Builder {
    req("GET", path)
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-version", "13")
}

fn uniform_401() -> String {
    format!("FastSteer: {UNAUTHORIZED_MESSAGE}")
}

/// FS-N1: the token of session A presented for session B, in every form, is the same 401 as an
/// unknown token; B is untouched and the attempt is audited as `session.denied`.
#[tokio::test]
async fn fs_n1_token_of_session_a_on_session_b_is_the_uniform_401() {
    let app = TestApp::basic();
    let (_a, token_a, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let (b, _token_b, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let unknown = SessionToken::generate();
    let mut bodies = Vec::new();
    for t in [token_a.as_str(), unknown.expose()] {
        let attempts = vec![
            req("GET", &format!("/cdp/{b}/json/version")).header("x-faststeer-session-token", t),
            bearer(req("GET", &format!("/cdp/{b}/json/version")), t),
            req("GET", &format!("/cdp/{b}/t/{t}/json/version")),
            ws_req(&format!("/cdp/{b}/t/{t}/devtools/browser")),
            bearer(ws_req(&format!("/cdp/{b}/devtools/browser")), t),
        ];
        for r in attempts {
            let (s, h, body) = app.send(r.body(Body::empty()).unwrap()).await;
            assert_eq!(s, StatusCode::UNAUTHORIZED);
            assert_eq!(h[header::WWW_AUTHENTICATE], "Bearer");
            bodies.push(body);
        }
        let (s, _, body) = app
            .send(
                req("GET", &format!("/api/v1/sessions/{b}"))
                    .header("x-faststeer-session-token", t)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap(),
            json!({"code": "unauthorized", "message": UNAUTHORIZED_MESSAGE})
        );
        let (s, _, _) = app
            .send(
                req("DELETE", &format!("/api/v1/sessions/{b}"))
                    .header("x-faststeer-session-token", t)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    assert!(bodies.iter().all(|b| *b == uniform_401()));
    assert!(app.cdp.ws().is_empty() && app.cdp.json().is_empty());
    let rec = app.backend.get(&SessionId::parse(&b).unwrap()).unwrap();
    assert_eq!(rec.attached(), 0);
    assert!(rec.end_reason.is_none());
    app.state.hooks.idle().await;
    let denied = app.audit_of("session.denied");
    assert_eq!(denied.len(), 14);
    assert!(
        denied
            .iter()
            .all(|d| d["fields"]["detail"]["reason"] == "bad-token")
    );
    assert_eq!(denied[0]["fields"]["detail"]["sessionId"], b.as_str());
    for line in app.lines.lock().unwrap().iter() {
        assert!(!line.contains(&token_a) && !line.contains(unknown.expose()));
    }
}

/// FS-N2: guessed ids get the same 401 as a real id with a wrong token, then 429 after the
/// failure limit, for a valid token too from that address (S1-05); no pod is created and other
/// client addresses keep working.
#[tokio::test]
async fn fs_n2_guessed_ids_are_uniform_and_rate_limited() {
    let yaml = config_yaml().replace(
        "platform:\n  store: memory",
        "limits: {tokenFailuresPerMinute: 5}\nplatform:\n  store: memory",
    );
    let app = TestApp::with_config(&yaml, FakeKnobs::default(), FakeProxy::new(Mode::Accept));
    let (real, token, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let wrong = SessionToken::generate();
    let probes = [
        format!("/cdp/{}/json/version", SessionId::generate()),
        format!(
            "/cdp/{}/t/{}/json/version",
            SessionId::generate(),
            wrong.expose()
        ),
        format!("/cdp/{real}/t/{}/json/version", wrong.expose()),
        "/cdp/notanid/json/version".to_string(),
        format!("/cdp/{real}/json/version"),
    ];
    let mut seen = Vec::new();
    for p in &probes {
        let (s, _, body) = app.send(req("GET", p).body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{p}");
        seen.push(body);
    }
    assert!(seen.iter().all(|b| *b == uniform_401()));
    let (s, h, body) = app
        .send(
            req(
                "GET",
                &format!("/cdp/{}/json/version", SessionId::generate()),
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert!(h.contains_key(header::RETRY_AFTER));
    assert!(body.starts_with("FastSteer: Too many failed authentication attempts"));
    let (s, _, _) = app
        .send(
            bearer(req("GET", &format!("/cdp/{real}/json/version")), &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(
        s,
        StatusCode::TOO_MANY_REQUESTS,
        "over the limit even a valid token is refused before it is evaluated (S1-05)"
    );
    let mut r = bearer(req("GET", &format!("/cdp/{real}/json/version")), &token)
        .body(Body::empty())
        .unwrap();
    r.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [198, 51, 100, 20],
            40000,
        ))));
    let (s, _, _) = app.send(r).await;
    assert_eq!(
        s,
        StatusCode::OK,
        "another client address is not locked out"
    );
    assert_eq!(app.backend.created_count(), 1);
}

/// S2-09: a flood of random sign-in cookies or API tokens from one client address is refused
/// with 429 once its failure budget is spent, before the credential is looked up; the 401 of the
/// failures themselves is unchanged, other addresses are not affected.
#[tokio::test]
async fn s2_09_random_credentials_from_one_address_are_limited_before_the_lookup() {
    let yaml = config_yaml().replace(
        "platform:\n  store: memory",
        "limits: {tokenFailuresPerMinute: 5}\nplatform:\n  store: memory",
    );
    let app = TestApp::with_config(&yaml, FakeKnobs::default(), FakeProxy::new(Mode::Accept));
    let from = |ip: [u8; 4], mut r: axum::http::Request<Body>| {
        r.extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                ip, 40000,
            ))));
        r
    };
    let mut codes = Vec::new();
    let mut failures = Vec::new();
    for i in 0..40 {
        let r = if i % 2 == 0 {
            req("GET", "/api/v1/sessions")
                .header(header::COOKIE, format!("fs_session=random{i}"))
                .body(Body::empty())
                .unwrap()
        } else {
            bearer(req("GET", "/api/v1/sessions"), &format!("fst_{i:064x}"))
                .body(Body::empty())
                .unwrap()
        };
        let (s, _, body) = app.send(from([198, 51, 100, 9], r)).await;
        if s == StatusCode::UNAUTHORIZED {
            assert!(body.contains(UNAUTHORIZED_MESSAGE), "request {i}: {body}");
            failures.push(body);
        }
        codes.push(s);
    }
    assert!(
        failures.windows(2).all(|w| w[0] == w[1]),
        "the 401 is the same for every failure"
    );
    let unauthorized = codes
        .iter()
        .filter(|c| **c == StatusCode::UNAUTHORIZED)
        .count();
    let limited = codes
        .iter()
        .filter(|c| **c == StatusCode::TOO_MANY_REQUESTS)
        .count();
    assert!(
        (5..=6).contains(&unauthorized) && unauthorized + limited == 40,
        "{unauthorized} answered 401, {limited} answered 429"
    );
    let (s, h, _) = app
        .send(from(
            [198, 51, 100, 9],
            bearer(req("GET", "/api/v1/sessions"), CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        ))
        .await;
    assert_eq!(
        s,
        StatusCode::TOO_MANY_REQUESTS,
        "a valid token is refused over the limit"
    );
    assert!(h.contains_key(header::RETRY_AFTER));
    let (s, _, _) = app
        .send(from(
            [198, 51, 100, 10],
            bearer(req("GET", "/api/v1/sessions"), CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        ))
        .await;
    assert_eq!(s, StatusCode::OK, "another client address is not limited");
}

/// FS-N3: a teammate with `sessions:read` (or `sessions:watch`) cannot attach with their own
/// credentials: 403.
#[tokio::test]
async fn fs_n3_teammate_cannot_attach_with_their_own_token() {
    let app = TestApp::basic();
    let (id, _, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    for t in [VIEWER_TOKEN, OTHER_TOKEN, LEAD_TOKEN, ADMIN_TOKEN] {
        for r in [
            bearer(ws_req(&format!("/cdp/{id}/devtools/browser")), t),
            bearer(req("GET", &format!("/cdp/{id}/json/version")), t),
        ] {
            let (s, _, body) = app.send(r.body(Body::empty()).unwrap()).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{t}: {body}");
            assert_eq!(
                body,
                "FastSteer: Only the session's owner or a holder of its session token may attach to it."
            );
        }
    }
    assert!(app.cdp.ws().is_empty() && app.cdp.json().is_empty());
    app.state.hooks.idle().await;
    assert!(
        app.audit_of("session.denied")
            .iter()
            .all(|d| d["fields"]["detail"]["reason"] == "not-owner")
    );
}

/// FS-N4: another team sees 404 for details, end and attach, 403 for list and create.
#[tokio::test]
async fn fs_n4_other_team_gets_404_and_403() {
    let app = TestApp::with_config(
        &two_teams(),
        FakeKnobs::default(),
        FakeProxy::new(Mode::Accept),
    );
    let outsider = app.scoped_token("outsider", "lead", "data").await;
    let (id, _, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let not_found = json!({"code": "not_found", "message": "No such session."});
    for (m, p) in [
        ("GET", format!("/api/v1/sessions/{id}")),
        ("DELETE", format!("/api/v1/sessions/{id}")),
        ("POST", format!("/api/v1/sessions/{id}/token")),
    ] {
        let (s, _, body) = app
            .send(bearer(req(m, &p), &outsider).body(Body::empty()).unwrap())
            .await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{m} {p}");
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), not_found);
    }
    let (s, _, body) = app
        .send(
            bearer(ws_req(&format!("/cdp/{id}/devtools/browser")), &outsider)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(body, "FastSteer: No such session.");
    let (s, _, _) = app
        .send(
            bearer(req("GET", "/api/v1/sessions?team=web"), &outsider)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = app
        .send(
            bearer(req("POST", "/api/v1/sessions"), &outsider)
                .body(json_body(json!({"team": "web"})))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(
        app.backend
            .get(&SessionId::parse(&id).unwrap())
            .unwrap()
            .end_reason
            .is_none()
    );
    assert_eq!(app.backend.created_count(), 1);
    app.state.hooks.idle().await;
    assert!(
        app.audit_of("session.denied")
            .iter()
            .any(|d| d["fields"]["detail"]["reason"] == "team")
    );
}

/// FS-N9 (the brief's N13-N15): a foreign `Origin` on every WebSocket route is 403 and creates
/// nothing; a foreign `Host` (DNS rebinding) is 421 on every route.
#[tokio::test]
async fn fs_n9_foreign_origin_is_403_on_every_websocket_route() {
    let app = TestApp::basic();
    let (id, token, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    for (r, what) in [
        (authed("/playwright", CI_TOKEN), "/playwright"),
        (authed("/playwright/1.65", CI_TOKEN), "/playwright/1.65"),
        (bearer(ws_req("/cdp"), CI_TOKEN), "/cdp"),
        (
            bearer(ws_req(&format!("/cdp/{id}/devtools/browser")), &token),
            "browser socket",
        ),
        (
            ws_req(&format!("/cdp/{id}/t/{token}/devtools/browser")),
            "path token socket",
        ),
        (
            bearer(req("GET", &format!("/cdp/{id}/json/version")), &token),
            "json",
        ),
    ] {
        for origin in [
            "https://evil.example",
            "null",
            "http://faststeer.example.com",
        ] {
            let r2 = clone_builder(&r).header(header::ORIGIN, origin);
            let (s, _, body) = app.send(r2.body(Body::empty()).unwrap()).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{what} {origin}");
            assert_eq!(
                body,
                "FastSteer: WebSocket connections from this web page's origin are not allowed."
            );
        }
        let _ = r;
    }
    let (s, _, _) = app
        .send(
            bearer(ws_req(&format!("/cdp/{id}/devtools/browser")), &token)
                .header(header::ORIGIN, "https://faststeer.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(
        s,
        StatusCode::SWITCHING_PROTOCOLS,
        "the public origin is allowed"
    );
    assert_eq!(app.backend.created_count(), 1);
    app.state.hooks.idle().await;
    assert!(
        app.audit_of("session.denied")
            .iter()
            .all(|d| d["fields"]["detail"]["reason"] == "origin")
    );
}

fn clone_builder(b: &axum::http::request::Builder) -> axum::http::request::Builder {
    let mut out = axum::http::Request::builder()
        .method(b.method_ref().unwrap().clone())
        .uri(b.uri_ref().unwrap().clone());
    for (k, v) in b.headers_ref().unwrap() {
        out = out.header(k, v);
    }
    out
}

#[tokio::test]
async fn fs_n9_foreign_host_is_421_dns_rebinding() {
    let app = TestApp::basic();
    for (p, text) in [
        ("/playwright", true),
        ("/cdp", true),
        ("/cdp/k3vq7m2h5xw4n6p7r2t5y7z3ab/json/version", true),
        ("/api/v1/info", false),
        ("/api/v1/sessions", false),
    ] {
        for host in [
            "evil.example",
            "evil.example:443",
            "faststeer.example.com.evil.example",
        ] {
            let mut r = authed(p, CI_TOKEN).body(Body::empty()).unwrap();
            r.headers_mut().insert(header::HOST, host.parse().unwrap());
            let (s, h, body) = app.send(r).await;
            assert_eq!(s, StatusCode::MISDIRECTED_REQUEST, "{p} {host}");
            if text {
                assert!(body.starts_with("FastSteer: This FastSteer installation does not answer"));
                assert_eq!(h[header::CONTENT_TYPE], "text/plain; charset=utf-8");
            } else {
                let v: Value = serde_json::from_str(&body).unwrap();
                assert_eq!(v["code"], "misdirected_host");
            }
            assert!(!body.contains("evil"));
        }
    }
    assert_eq!(app.backend.created_count(), 0);
    let mut r = bearer(req("GET", "/api/v1/info"), CI_TOKEN)
        .body(Body::empty())
        .unwrap();
    r.headers_mut()
        .insert(header::HOST, "FASTSTEER.example.com:443".parse().unwrap());
    assert_eq!(app.send(r).await.0, StatusCode::OK);
}

/// FS-N10: discovery requests without a token are 401 and create nothing.
#[tokio::test]
async fn fs_n10_discovery_without_a_token_is_401_and_creates_nothing() {
    let app = TestApp::basic();
    let (id, _, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let (s, _, _) = app
        .send(req("GET", "/cdp/json").body(Body::empty()).unwrap())
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    for p in [
        "/cdp/json/version".to_string(),
        format!("/cdp/{id}/json/version"),
        format!("/cdp/{id}/json/list"),
    ] {
        let (s, _, body) = app.send(req("GET", &p).body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{p}");
        assert_eq!(body, uniform_401());
    }
    let (s, _, _) = app
        .send(ws_req("/playwright").body(Body::empty()).unwrap())
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(app.backend.created_count(), 1);
    assert!(app.cdp.json().is_empty());
}

/// FS-N11: reserved labels, labels not on the team's list and TTLs above the team's are 400
/// naming the field; nothing is created.
#[tokio::test]
async fn fs_n11_reserved_labels_and_ttls_are_400_naming_the_field() {
    let app = TestApp::basic();
    for (body, field) in [
        (
            json!({"team": "web", "labels": {"team": "x"}}),
            "labels.team",
        ),
        (
            json!({"team": "web", "labels": {"stage": "x"}}),
            "labels.stage",
        ),
        (
            json!({"team": "web", "ttl": {"idleSeconds": 7200}}),
            "ttl.idleSeconds",
        ),
        (
            json!({"team": "web", "ttl": {"maxSeconds": 86401}}),
            "ttl.maxSeconds",
        ),
    ] {
        let (s, _, text) = app
            .send(
                bearer(req("POST", "/api/v1/sessions"), CI_TOKEN)
                    .body(json_body(body.clone()))
                    .unwrap(),
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["details"]["field"], field, "{text}");
    }
    assert_eq!(app.backend.created_count(), 0);
}

/// FS-N16 (server side): a storm of creates by one user stays within the per-user limit and the
/// queue bound; nothing is left queued.
#[tokio::test(start_paused = true)]
async fn fs_n16_create_storm_holds_the_limits() {
    let yaml =
        yaml_with("    maxSessionsPerUser: 3\n    queue: {maxLength: 2, maxWaitSeconds: 2}\n")
            .replace(
                "platform:\n  store: memory",
                "limits: {createsPerSecond: 1000, createsBurst: 1000}\nplatform:\n  store: memory",
            );
    let mut knobs = FakeKnobs::default();
    knobs
        .slots
        .insert(faststeer_core::ids::TeamName::parse("web").unwrap(), 2);
    let app = TestApp::with_config(&yaml, knobs, FakeProxy::new(Mode::Accept));
    let mut tasks = Vec::new();
    for _ in 0..30 {
        let router = app.router.clone();
        tasks.push(tokio::spawn(async move {
            use tower::ServiceExt;
            router
                .oneshot(
                    bearer(req("POST", "/api/v1/sessions"), CI_TOKEN)
                        .body(json_body(json!({"team": "web"})))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        }));
    }
    let mut by_status = std::collections::BTreeMap::new();
    for t in tasks {
        *by_status.entry(t.await.unwrap().as_u16()).or_insert(0) += 1;
    }
    assert_eq!(by_status.get(&201), Some(&2), "{by_status:?}");
    assert_eq!(by_status.values().sum::<i32>(), 30);
    assert!(
        by_status.keys().all(|s| [201, 429, 503].contains(s)),
        "{by_status:?}"
    );
    assert_eq!(app.backend.list(&SessionFilter::default()).len(), 2);
    assert_eq!(app.backend.created_count(), 2);
    assert_eq!(
        app.state
            .scheduler
            .queued(&faststeer_core::ids::TeamName::parse("web").unwrap()),
        0
    );
}

/// FS-N19: the old token stops working at once after rotation.
#[tokio::test]
async fn fs_n19_rotated_token_is_401() {
    let app = TestApp::basic();
    let (id, old, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let (s, _, _) = app
        .send(
            bearer(
                req("POST", &format!("/api/v1/sessions/{id}/token")),
                CI_TOKEN,
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    for r in [
        req("GET", &format!("/cdp/{id}/t/{old}/json/version")),
        bearer(req("GET", &format!("/cdp/{id}/json/version")), &old),
    ] {
        let (s, _, body) = app.send(r.body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        assert_eq!(body, uniform_401());
    }
}

/// FS-R29: with `egress.verify: required` and a failed egress probe, every route that creates a
/// session answers 503 `egress_not_enforced` and creates nothing.
#[tokio::test]
async fn fs_r29_egress_not_enforced_refuses_new_sessions_on_every_route() {
    use faststeer_core::backend::{BackendStatus, EgressStatus};
    let app = TestApp::basic();
    let now = chrono::Utc::now();
    app.backend.set_status(BackendStatus {
        cache_synced: true,
        last_api_contact: Some(now),
        egress: EgressStatus::NotEnforced {
            checked_at: now,
            reachable: vec!["198.51.100.10:443".into()],
        },
        prepull: vec![],
        warm: vec![],
    });
    let (s, _, body) = app
        .send(
            bearer(req("POST", "/api/v1/sessions"), CI_TOKEN)
                .body(json_body(json!({"team": "web"})))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["code"],
        "egress_not_enforced"
    );
    let (s, _, body) = app
        .send(
            bearer(ws_req("/cdp"), CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.starts_with("FastSteer: New sessions are refused because the egress check"));
    let (s, _, _) = app
        .send(authed("/playwright", CI_TOKEN).body(Body::empty()).unwrap())
        .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(app.backend.created_count(), 0);
}

/// K-01: egress refusal is per team. Another team's failing probe (the combined status is not
/// enforced) does not refuse a team whose own probe passed; a team whose own probe failed is
/// refused even while the combined status says enforced.
#[tokio::test]
async fn k_01_egress_refusal_checks_only_the_sessions_team() {
    use faststeer_core::TeamName;
    use faststeer_core::backend::{BackendStatus, EgressStatus};
    let app = TestApp::basic();
    let web = TeamName::parse("web").unwrap();
    let now = chrono::Utc::now();
    let not_enforced = EgressStatus::NotEnforced {
        checked_at: now,
        reachable: vec!["198.51.100.10:443 (team data)".into()],
    };
    let status = |egress: EgressStatus| BackendStatus {
        cache_synced: true,
        last_api_contact: Some(now),
        egress,
        prepull: vec![],
        warm: vec![],
    };
    let create = || {
        bearer(req("POST", "/api/v1/sessions"), CI_TOKEN)
            .body(json_body(json!({"team": "web"})))
            .unwrap()
    };

    app.backend.set_status(status(not_enforced.clone()));
    app.backend
        .set_team_egress(&web, EgressStatus::Enforced { checked_at: now });
    let (s, _, body) = app.send(create()).await;
    assert_eq!(s, StatusCode::CREATED, "{body}");
    assert_eq!(app.backend.created_count(), 1);

    app.backend
        .set_status(status(EgressStatus::Enforced { checked_at: now }));
    app.backend.set_team_egress(&web, not_enforced);
    let (s, _, body) = app.send(create()).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["code"], "egress_not_enforced");
    assert!(
        v["message"]
            .as_str()
            .unwrap()
            .contains("session pods of team web can reach"),
        "{v}"
    );
    let (s, _, _) = app
        .send(authed("/playwright", CI_TOKEN).body(Body::empty()).unwrap())
        .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(app.backend.created_count(), 1);
}

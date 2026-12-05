//! Regression tests of the S1 security review (`sec/S1-review.md`), one or more per finding,
//! named after it. They started as the review's proofs of concept and assert the secure
//! behaviour.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use chrono::Utc;
use faststeer_core::audit::AttachAuth;
use faststeer_core::backend::SessionBackend;
use faststeer_core::hooks::{ConnInfo, ConnKind, ProxyHooks};
use faststeer_core::ids::{SessionId, SessionToken, TeamName};
use faststeer_core::testing::FakeKnobs;
use franshub_auth::{ApiToken, TokenStore, hash_token};
use serde_json::{Value, json};

use crate::common::*;

fn ws_req(path: &str) -> axum::http::request::Builder {
    req("GET", path)
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-version", "13")
}

fn from(mut r: Request<Body>, peer: [u8; 4]) -> Request<Body> {
    r.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((peer, 40000))));
    r
}

fn managed(value: &str, name: &str, team: &str) -> ApiToken {
    let now = Utc::now();
    ApiToken {
        id: uuid::Uuid::new_v4(),
        name: name.into(),
        sha256: hash_token(value),
        role: "user".into(),
        scopes: vec![team.into()],
        global: false,
        description: None,
        created_by: "test".into(),
        created_at: now,
        expires_at: now + chrono::Duration::days(1),
        last_used_at: None,
        revoked_at: None,
        revoked: false,
        parent_id: None,
    }
}

async fn rotate(app: &TestApp, id: &str, token: &str) -> (StatusCode, String) {
    let (s, _, body) = app
        .send(
            bearer(req("POST", &format!("/api/v1/sessions/{id}/token")), token)
                .header("x-fransHub-request", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    (s, body)
}

async fn attach(app: &TestApp, path: &str, token: Option<&str>) -> StatusCode {
    let b = ws_req(path);
    let b = match token {
        Some(t) => bearer(b, t),
        None => b,
    };
    app.send(b.body(Body::empty()).unwrap()).await.0
}

/// S1-01: a lead (sessions:end, never attach per FS-N3/FS-R24) may not rotate a teammate's
/// session token: 403 with no token, and the owner's token keeps working. The lead may still
/// end the session.
#[tokio::test]
async fn s1_01_lead_rotation_yields_no_token_and_the_owner_keeps_control() {
    let app = TestApp::basic();
    let (id, owner_token, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let (s, body) = rotate(&app, &id, LEAD_TOKEN).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
    assert!(
        !body.contains("fss_") && !body.contains("\"token\""),
        "{body}"
    );
    assert_eq!(
        attach(
            &app,
            &format!("/cdp/{id}/t/{owner_token}/devtools/browser"),
            None
        )
        .await,
        StatusCode::SWITCHING_PROTOCOLS
    );
    let (s, body) = rotate(&app, &id, OTHER_TOKEN).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "a teammate: {body}");
    let (s, body) = rotate(&app, &id, CI_TOKEN).await;
    assert_eq!(s, StatusCode::OK, "the owner: {body}");
    let (s, _, _) = app
        .send(
            bearer(req("DELETE", &format!("/api/v1/sessions/{id}")), LEAD_TOKEN)
                .header("x-fransHub-request", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::ACCEPTED, "sessions:end still ends it");
}

/// S1-02: the owner is the managed token's id, not its name. A token created later with a
/// revoked token's name gets 404 on the old sessions from another team, and is only a teammate
/// (403, no attach, no rotation) in the same team.
#[tokio::test]
async fn s1_02_reused_managed_token_name_does_not_inherit_ownership() {
    let app = TestApp::with_config(
        &two_teams(),
        FakeKnobs::default(),
        FakeProxy::new(Mode::Accept),
    );
    let v1 = format!("fst_{}", "a".repeat(64));
    let t1 = managed(&v1, "ci-bot", "web");
    assert!(app.tokens.create(&t1, Utc::now()).await.unwrap());
    let (id, _, _) = create_cdp(&app, &v1, json!({"team": "web"})).await;
    assert_eq!(
        attach(&app, &format!("/cdp/{id}/devtools/browser"), Some(&v1)).await,
        StatusCode::SWITCHING_PROTOCOLS,
        "the creating token is the owner"
    );
    assert!(app.tokens.revoke(t1.id, Utc::now()).await.unwrap());

    let v2 = format!("fst_{}", "b".repeat(64));
    let t2 = managed(&v2, "ci-bot", "data");
    assert!(app.tokens.create(&t2, Utc::now()).await.unwrap());
    assert_eq!(
        attach(&app, &format!("/cdp/{id}/devtools/browser"), Some(&v2)).await,
        StatusCode::NOT_FOUND,
        "a token of team data with the same name"
    );
    let (s, _, _) = app
        .send(
            bearer(req("GET", &format!("/api/v1/sessions/{id}")), &v2)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(rotate(&app, &id, &v2).await.0, StatusCode::NOT_FOUND);
    assert!(app.tokens.revoke(t2.id, Utc::now()).await.unwrap());

    let v3 = format!("fst_{}", "c".repeat(64));
    let t3 = managed(&v3, "ci-bot", "web");
    assert!(app.tokens.create(&t3, Utc::now()).await.unwrap());
    assert_eq!(
        attach(&app, &format!("/cdp/{id}/devtools/browser"), Some(&v3)).await,
        StatusCode::FORBIDDEN,
        "a new token of team web with the same name is a teammate, not the owner"
    );
    assert_eq!(rotate(&app, &id, &v3).await.0, StatusCode::FORBIDDEN);
    assert_eq!(app.ws_upgrades(), 1);
}

impl TestApp {
    fn ws_upgrades(&self) -> usize {
        self.cdp.ws().len()
    }
}

/// S1-04: rotation closes the connections opened with the old token (on this replica at once);
/// connections of the owner's principal auth stay.
#[tokio::test]
async fn s1_04_rotation_closes_connections_of_the_old_token() {
    let app = TestApp::basic();
    let (id, old, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let sid = SessionId::parse(&id).unwrap();
    assert_eq!(
        attach(&app, &format!("/cdp/{id}/t/{old}/devtools/browser"), None).await,
        StatusCode::SWITCHING_PROTOCOLS
    );
    assert_eq!(
        attach(&app, &format!("/cdp/{id}/devtools/browser"), Some(CI_TOKEN)).await,
        StatusCode::SWITCHING_PROTOCOLS
    );
    assert_eq!(app.state.hooks.tracked(&sid), 2);
    let (s, body) = rotate(&app, &id, CI_TOKEN).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    eventually("the old token's connection closes", || {
        app.state.hooks.tracked(&sid) == 1
    })
    .await;
    app.state.hooks.idle().await;
    assert_eq!(
        app.audit_of("session.detach").len(),
        1,
        "the connection opened with the rotated token is detached, the owner's stays"
    );
    let new: Value = serde_json::from_str(&body).unwrap();
    let new = new["token"].as_str().unwrap();
    assert_eq!(
        attach(&app, &format!("/cdp/{id}/t/{new}/devtools/browser"), None).await,
        StatusCode::SWITCHING_PROTOCOLS
    );
}

/// S1-04: a rotation on another replica reaches this one through the backend's session event
/// (the pod annotation's new hash) and closes the old token's connections within 2 s.
#[tokio::test]
async fn s1_04_rotation_on_another_replica_closes_within_two_seconds() {
    let app = TestApp::basic();
    let (id, old, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let sid = SessionId::parse(&id).unwrap();
    let r = ws_req(&format!("/cdp/{id}/devtools/browser"))
        .header("x-faststeer-session-token", &old)
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.send(r).await.0, StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(app.state.hooks.tracked(&sid), 1);
    let started = Instant::now();
    app.backend
        .set_token_hash(&sid, &SessionToken::generate().sha256_hex())
        .await
        .unwrap();
    eventually("the connection closes", || {
        app.state.hooks.tracked(&sid) == 0
    })
    .await;
    assert!(started.elapsed() < Duration::from_secs(2));
    app.state.hooks.idle().await;
    assert_eq!(app.audit_of("session.detach").len(), 1);
}

/// S1-05: over the failure limit a correct credential is refused like a wrong one until the
/// bucket refills, so the limiter stops guessing (also for API tokens on `/cdp/{id}/...`).
#[tokio::test]
async fn s1_05_failure_limit_stops_guessing() {
    let yaml = config_yaml().replace(
        "platform:\n  store: memory",
        "limits: {tokenFailuresPerMinute: 3}\nplatform:\n  store: memory",
    );
    let app = TestApp::with_config(&yaml, FakeKnobs::default(), FakeProxy::new(Mode::Accept));
    let (id, token, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    for i in 0..10 {
        let (s, _, _) = app
            .send(
                bearer(
                    req("GET", &format!("/cdp/{id}/json/version")),
                    &format!("guess-{i}-0123456789abcdef"),
                )
                .body(Body::empty())
                .unwrap(),
            )
            .await;
        assert!(s == StatusCode::UNAUTHORIZED || s == StatusCode::TOO_MANY_REQUESTS);
    }
    let (s, _, _) = app
        .send(
            req("GET", &format!("/cdp/{id}/t/{token}/json/version"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(
        s,
        StatusCode::TOO_MANY_REQUESTS,
        "after the failure limit a correct session token is refused"
    );
    let (s, _, _) = app
        .send(
            bearer(req("GET", &format!("/cdp/{id}/json/version")), CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(
        s,
        StatusCode::TOO_MANY_REQUESTS,
        "after the failure limit a correct API token is refused on /cdp/{{id}}"
    );
    let (s, _, _) = app
        .send(from(
            req("GET", &format!("/cdp/{id}/t/{token}/json/version"))
                .body(Body::empty())
                .unwrap(),
            [198, 51, 100, 30],
        ))
        .await;
    assert_eq!(
        s,
        StatusCode::TOO_MANY_REQUESTS,
        "the session id's bucket is over the limit too"
    );
    let (s, _, _) = app
        .send(from(
            bearer(req("GET", &format!("/cdp/{id}/json/version")), CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
            [198, 51, 100, 30],
        ))
        .await;
    assert_eq!(
        s,
        StatusCode::OK,
        "the owner's principal auth from another address is not locked out by the session's bucket"
    );
}

/// S1-05: behind a trusted proxy the limits key on the forwarded client address; from any other
/// peer `X-Forwarded-For` is ignored.
#[tokio::test]
async fn s1_05_limits_key_on_the_trusted_client_address() {
    let yaml = config_yaml()
        .replace(
            "  listen: 127.0.0.1:18080\n",
            "  listen: 127.0.0.1:18080\n  trustedProxies: [10.0.0.0/8]\n",
        )
        .replace(
            "platform:\n  store: memory",
            "limits: {tokenFailuresPerMinute: 2}\nplatform:\n  store: memory",
        );
    let app = TestApp::with_config(&yaml, FakeKnobs::default(), FakeProxy::new(Mode::Accept));
    let probe = |xff: &str| {
        req(
            "GET",
            &format!("/cdp/{}/json/version", SessionId::generate()),
        )
        .header("x-forwarded-for", xff)
        .body(Body::empty())
        .unwrap()
    };
    for _ in 0..2 {
        let r = from(probe("203.0.113.1"), [10, 0, 0, 5]);
        assert_eq!(app.send(r).await.0, StatusCode::UNAUTHORIZED);
    }
    let r = from(probe("203.0.113.1"), [10, 0, 0, 5]);
    assert_eq!(app.send(r).await.0, StatusCode::TOO_MANY_REQUESTS);
    let r = from(probe("203.0.113.2"), [10, 0, 0, 5]);
    assert_eq!(
        app.send(r).await.0,
        StatusCode::UNAUTHORIZED,
        "another client behind the same ingress has its own bucket"
    );
    for _ in 0..2 {
        let r = from(probe("203.0.113.3"), [198, 51, 100, 9]);
        assert_eq!(app.send(r).await.0, StatusCode::UNAUTHORIZED);
    }
    let r = from(probe("203.0.113.4"), [198, 51, 100, 9]);
    assert_eq!(
        app.send(r).await.0,
        StatusCode::TOO_MANY_REQUESTS,
        "an untrusted peer cannot pick its bucket with X-Forwarded-For"
    );
}

/// S1-06: tokens are masked by pattern, not by a capped list of literals: refusal bodies that
/// echo client input never carry one, however many tokens were handed out.
#[tokio::test]
async fn s1_06_refusals_mask_tokens_by_pattern() {
    let app = TestApp::basic();
    let token = SessionToken::generate();
    let (s, _, body) = app
        .send(
            authed(&format!("/playwright?browser={}", token.expose()), CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains("unknown browser ***"), "{body}");
    assert!(!body.contains("fss_"), "{body}");
    let text = (0..300)
        .map(|_| SessionToken::generate().expose().to_string())
        .collect::<Vec<_>>()
        .join(",");
    assert!(!app.state.redactor.scrub(&text).contains("fss_"));
}

/// S1-08: a `/json/new` navigation (the proxy reports `via = "/json/new"`) is audited as
/// `navigation.requested` with `via: json/new`.
#[tokio::test]
async fn s1_08_json_new_navigation_is_audited() {
    let app = TestApp::basic();
    let (id, _, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let c = ConnInfo {
        session: SessionId::parse(&id).unwrap(),
        team: TeamName::parse("web").unwrap(),
        principal: "ci".into(),
        auth: AttachAuth::PathToken,
        kind: ConnKind::Json,
        remote: "198.51.100.7".parse().unwrap(),
    };
    let url = url::Url::parse("https://example.com/x").unwrap();
    app.state.hooks.on_navigation(&c, &url, "/json/new");
    app.state.hooks.on_navigation(&c, &url, "json/new");
    app.state.hooks.idle().await;
    let recs = app.audit_of("navigation.requested");
    assert_eq!(
        recs.len(),
        2,
        "the /json/new navigation left no audit record"
    );
    for r in recs {
        assert!(r.to_string().contains("\"json/new\""), "{r}");
    }
}

/// S1-09: request headers over §9 (16 KiB in total or more than 100) answer 431, as JSON on the
/// API and as text on the WebSocket routes.
#[tokio::test]
async fn s1_09_oversized_headers_get_431() {
    let app = TestApp::basic();
    let big = "a".repeat(16 * 1024 + 1);
    let (s, _, body) = app
        .send(
            req("GET", "/api/v1/info")
                .header(header::COOKIE, &big)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["code"], "headers_too_large");
    assert!(
        v["message"]
            .as_str()
            .unwrap()
            .contains("limit is 16384 bytes"),
        "{body}"
    );
    let mut r = req(
        "GET",
        &format!("/cdp/{}/json/version", SessionId::generate()),
    );
    for i in 0..101 {
        r = r.header(format!("x-h{i}"), "1");
    }
    let (s, _, body) = app.send(r.body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    assert!(
        body.starts_with("FastSteer: request header count"),
        "{body}"
    );
    let (s, _, _) = app
        .send(
            req("GET", "/api/v1/info")
                .header(header::COOKIE, "a".repeat(8 * 1024))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_ne!(s, StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
}

/// S1-10: CDP WebSocket opens are rate-limited per session (each open and close patches the
/// pod twice).
#[tokio::test]
async fn s1_10_websocket_opens_are_rate_limited_per_session() {
    let yaml = config_yaml().replace("cdp:\n", "cdp:\n  maxControlConnections: 16\n");
    let app = TestApp::with_config(&yaml, FakeKnobs::default(), FakeProxy::new(Mode::Accept));
    let (id, token, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let path = format!("/cdp/{id}/t/{token}/devtools/browser");
    for i in 0..10 {
        assert_eq!(
            attach(&app, &path, None).await,
            StatusCode::SWITCHING_PROTOCOLS,
            "open {i}"
        );
    }
    let (s, h, body) = app.send(ws_req(&path).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert!(h.contains_key(header::RETRY_AFTER));
    assert!(body.starts_with("FastSteer: Too many connections opened to this session"));
}

/// S1-10: concurrent opens never exceed `cdp.maxControlConnections`: connections this replica
/// is opening count before their attach patches land.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s1_10_concurrent_opens_stay_within_the_attachment_cap() {
    let app = std::sync::Arc::new(TestApp::basic());
    let (id, token, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let path = format!("/cdp/{id}/t/{token}/devtools/browser");
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let app = app.clone();
        let path = path.clone();
        tasks.push(tokio::spawn(async move {
            app.send(ws_req(&path).body(Body::empty()).unwrap()).await.0
        }));
    }
    let mut upgraded = 0;
    for t in tasks {
        match t.await.unwrap() {
            StatusCode::SWITCHING_PROTOCOLS => upgraded += 1,
            s => assert_eq!(s, StatusCode::CONFLICT),
        }
    }
    assert_eq!(upgraded, 4, "maxControlConnections is 4");
}

/// S1-10: `session.denied` records of anonymous callers are sampled per client address, so an
/// unauthenticated flood cannot drive audit writes; the failure answers stay uniform.
#[tokio::test]
async fn s1_10_anonymous_denials_are_sampled_in_audit() {
    let app = TestApp::basic();
    for _ in 0..100 {
        let (s, _, _) = app
            .send(
                req(
                    "GET",
                    &format!("/cdp/{}/json/version", SessionId::generate()),
                )
                .body(Body::empty())
                .unwrap(),
            )
            .await;
        assert!(s == StatusCode::UNAUTHORIZED || s == StatusCode::TOO_MANY_REQUESTS);
    }
    app.state.hooks.idle().await;
    let n = app.audit_of("session.denied").len();
    assert!((1..=30).contains(&n), "{n} session.denied records");
    let (s, _, _) = app
        .send(from(
            req(
                "GET",
                &format!("/cdp/{}/json/version", SessionId::generate()),
            )
            .body(Body::empty())
            .unwrap(),
            [198, 51, 100, 44],
        ))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    app.state.hooks.idle().await;
    assert_eq!(
        app.audit_of("session.denied").len(),
        n + 1,
        "another address is audited"
    );
}

/// S1-11: exposeNetwork is off unless the team allows it, and then only the team's
/// `exposeNetworkPatterns` (default `<loopback>`) are accepted.
#[tokio::test]
async fn s1_11_expose_network_is_off_by_default_and_rules_are_checked() {
    let with = |header: &str| {
        authed("/playwright", CI_TOKEN)
            .header("x-playwright-proxy", header)
            .body(Body::empty())
            .unwrap()
    };
    let app = TestApp::basic();
    let (s, _, body) = app.send(with("<loopback>")).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{body}");

    let proxy = FakeProxy::new(Mode::Accept);
    let app = TestApp::with_config(
        &yaml_with("    allowExposeNetwork: true\n"),
        FakeKnobs::default(),
        proxy.clone(),
    );
    let (s, _, body) = app.send(with("*")).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body.contains("does not allow the exposeNetwork rule *"),
        "{body}"
    );
    let (s, _, body) = app.send(with("<loopback>,*.example.com")).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
    let (s, _, body) = app.send(with("not a rule")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    let (s, _, _) = app.send(with("<loopback>")).await;
    assert_eq!(s, StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(app.backend.created_count(), 1);

    let proxy = FakeProxy::new(Mode::Accept);
    let app = TestApp::with_config(
        &yaml_with(
            "    allowExposeNetwork: true\n    exposeNetworkPatterns: [\"<loopback>\", \"*.example.com\"]\n",
        ),
        FakeKnobs::default(),
        proxy.clone(),
    );
    let (s, _, body) = app.send(with("<loopback>, *.example.com")).await;
    assert_eq!(s, StatusCode::SWITCHING_PROTOCOLS, "{body}");
    assert_eq!(
        proxy.calls()[0].0.expose_network.as_deref(),
        Some("<loopback>,*.example.com"),
        "the pod gets the checked rules only"
    );
}

/// K-09: unauthenticated sign-in starts (each one writes a pending login to the store) are
/// limited per client address before the platform runs; other addresses can still sign in.
#[tokio::test]
async fn k_09_sign_in_starts_are_limited_per_client_address() {
    let app = TestApp::basic();
    let login = |peer: [u8; 4]| from(req("GET", "/auth/login").body(Body::empty()).unwrap(), peer);
    for i in 0..faststeer_server::edge::LOGINS_PER_WINDOW {
        let (s, _, _) = app.send(login([198, 51, 100, 50])).await;
        assert_ne!(s, StatusCode::TOO_MANY_REQUESTS, "start {i}");
    }
    let (s, h, body) = app.send(login([198, 51, 100, 50])).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert!(h.contains_key(header::RETRY_AFTER));
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["code"], "rate_limited");
    let (s, _, _) = app.send(login([198, 51, 100, 51])).await;
    assert_ne!(
        s,
        StatusCode::TOO_MANY_REQUESTS,
        "no lock-out of other clients"
    );
}

/// Control (passed on 3d0b284 too): parallel creates by one user stay within
/// maxSessionsPerUser.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s1_control_per_user_limit_races() {
    let yaml = config_yaml().replace(
        "    maxSessions: 2\n",
        "    maxSessions: 50\n    maxSessionsPerUser: 2\n",
    );
    let app = std::sync::Arc::new(TestApp::with_config(
        &yaml,
        FakeKnobs::default(),
        FakeProxy::new(Mode::Accept),
    ));
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let app = app.clone();
        tasks.push(tokio::spawn(async move {
            app.send(
                bearer(req("POST", "/api/v1/sessions"), CI_TOKEN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(json_body(json!({"team": "web"})))
                    .unwrap(),
            )
            .await
            .0
        }));
    }
    let mut created = 0;
    for t in tasks {
        if t.await.unwrap() == StatusCode::CREATED {
            created += 1;
        }
    }
    let live = app
        .backend
        .list(&faststeer_core::model::SessionFilter {
            limit: 200,
            ..Default::default()
        })
        .len();
    assert!(
        created <= 2 && live <= 2,
        "maxSessionsPerUser 2, but {created} creates succeeded and {live} sessions are live"
    );
}

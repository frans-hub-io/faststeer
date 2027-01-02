//! The failure limits of sign-in cookies, API tokens and session tokens
//! (`limits.tokenFailuresPerMinute`), and the limits of managed tokens.

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Utc};
use faststeer_core::config::Config;
use faststeer_core::ids::ReplicaId;
use faststeer_core::testing::{FakeBackend, FakeKnobs};
use faststeer_server::audit::{AuditOut, LineAudit};
use faststeer_server::setup::{self, Loaded};
use faststeer_server::state::{AppState, Wiring};
use faststeer_server::stores::Stores;
use franshub_access::AccessPolicy;
use franshub_auth::{ApiToken, MemoryTokenStore, StaticTokens, TokenStore};
use franshub_oidc::{MemorySessionStore, OidcConfig, PendingLogin, SessionRecord, SessionStore};

use super::common::*;

/// The platform's in-memory sign-in store, counting its lookups.
struct CountingSessions {
    inner: MemorySessionStore,
    session: AtomicUsize,
    delete: AtomicUsize,
    take: AtomicUsize,
}

#[async_trait]
impl SessionStore for CountingSessions {
    async fn create_session(
        &self,
        key: &str,
        record: &SessionRecord,
        expires_at: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        self.inner.create_session(key, record, expires_at).await
    }
    async fn session(&self, key: &str) -> anyhow::Result<Option<SessionRecord>> {
        self.session.fetch_add(1, SeqCst);
        self.inner.session(key).await
    }
    async fn touch_session(
        &self,
        key: &str,
        last_seen: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        self.inner.touch_session(key, last_seen, expires_at).await
    }
    async fn delete_session(&self, key: &str) -> anyhow::Result<Option<SessionRecord>> {
        self.delete.fetch_add(1, SeqCst);
        self.inner.delete_session(key).await
    }
    async fn put_login(
        &self,
        key: &str,
        login: &PendingLogin,
        expires_at: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        #[allow(deprecated)]
        self.inner.put_login(key, login, expires_at).await
    }
    async fn take_login(
        &self,
        key: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Option<PendingLogin>> {
        self.take.fetch_add(1, SeqCst);
        self.inner.take_login(key, now).await
    }
    async fn purge_expired(&self, now: DateTime<Utc>) -> anyhow::Result<u64> {
        self.inner.purge_expired(now).await
    }
}

struct CountingTokens {
    inner: Arc<MemoryTokenStore>,
    by_hash: AtomicUsize,
}

#[async_trait]
impl TokenStore for CountingTokens {
    async fn create(&self, token: &ApiToken, now: DateTime<Utc>) -> anyhow::Result<bool> {
        self.inner.create(token, now).await
    }
    async fn get(&self, id: uuid::Uuid) -> anyhow::Result<Option<ApiToken>> {
        self.inner.get(id).await
    }
    async fn by_hash(&self, sha256: &str) -> anyhow::Result<Option<ApiToken>> {
        self.by_hash.fetch_add(1, SeqCst);
        self.inner.by_hash(sha256).await
    }
    async fn list(&self) -> anyhow::Result<Vec<ApiToken>> {
        self.inner.list().await
    }
    async fn revoke(&self, id: uuid::Uuid, at: DateTime<Utc>) -> anyhow::Result<bool> {
        self.inner.revoke(id, at).await
    }
    async fn touch(&self, id: uuid::Uuid, at: DateTime<Utc>) -> anyhow::Result<()> {
        self.inner.touch(id, at).await
    }
    async fn count_active(&self, now: DateTime<Utc>) -> anyhow::Result<i64> {
        self.inner.count_active(now).await
    }
    async fn purge_inactive_before(&self, at: DateTime<Utc>) -> anyhow::Result<u64> {
        self.inner.purge_inactive_before(at).await
    }
}

const LIMIT: usize = 5;
const FLOOD: usize = 200;

/// The test app with OIDC configured (not discovered: no network) and counting stores.
fn oidc_app() -> (TestApp, Arc<CountingSessions>, Arc<CountingTokens>) {
    let yaml = config_yaml().replace(
        "platform:\n  store: memory",
        &format!("limits: {{tokenFailuresPerMinute: {LIMIT}}}\nplatform:\n  store: memory"),
    );
    let cfg = Config::from_yaml_with_env(&yaml, |_| None).unwrap();
    let catalog = Arc::new(setup::catalog().unwrap());
    let policy = AccessPolicy::parse(catalog, "bindings: []\n").unwrap();
    let static_tokens = StaticTokens::parse(&tokens_file(), &policy).unwrap();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let loaded = Loaded {
        config_file: "config.yaml".into(),
        cfg: Arc::new(cfg),
        policy: Arc::new(policy),
        static_tokens,
        oidc: Some(OidcConfig {
            issuer: "https://idp.example.com/realms/test".into(),
            client_id: "faststeer".into(),
            client_secret: Some("0123456789abcdef0123456789abcdef".into()),
            redirect_url: "https://faststeer.example.com/auth/callback".into(),
            ..OidcConfig::default()
        }),
        bind_identity: true,
        pairwise_subjects: false,
        seal_key: None,
    };
    let memory = Arc::new(MemoryTokenStore::default());
    let tokens = Arc::new(CountingTokens {
        inner: memory.clone(),
        by_hash: AtomicUsize::new(0),
    });
    let sessions = Arc::new(CountingSessions {
        inner: MemorySessionStore::new(1000, 1000),
        session: AtomicUsize::new(0),
        delete: AtomicUsize::new(0),
        take: AtomicUsize::new(0),
    });
    let stores = Stores {
        tokens: tokens.clone(),
        sessions: sessions.clone(),
        ..Stores::memory()
    };
    let (built, cfg) = setup::platform(
        loaded,
        Arc::new(LineAudit::new(AuditOut::Memory(lines.clone()))),
        stores,
    )
    .unwrap();
    assert!(built.oidc.is_some(), "OIDC is on");
    let backend = Arc::new(FakeBackend::new(FakeKnobs::default()));
    let cdp = FakeCdp::new();
    let state = AppState::new(
        cfg,
        built.platform,
        Wiring {
            backend: backend.clone(),
            proxy: FakeProxy::new(Mode::Accept),
            cdp: cdp.clone(),
            replica: ReplicaId {
                pod_name: "faststeer-0".into(),
                pod_uid: "6f1c1f3e-8a5b-4b6c-9d2e-0a1b2c3d4e5f".into(),
            },
            live_view: Arc::new(faststeer_server::live_view::RealLiveView::default()),
            fastproof: None,
        },
    );
    let app = TestApp {
        router: faststeer_server::app::router(state.clone()),
        state,
        backend,
        cdp,
        tokens: memory,
        lines,
    };
    (app, sessions, tokens)
}

fn from(ip: [u8; 4], mut r: Request<Body>) -> Request<Body> {
    r.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            ip, 40000,
        ))));
    r
}

const SHARED: [u8; 4] = [198, 51, 100, 66];
const OTHER: [u8; 4] = [198, 51, 100, 20];

/// A value of the shape of the platform's random secrets, different for every `i`.
fn secret(i: usize) -> String {
    format!("{i:043}")
}

fn with_token(path: &str, token: &str) -> Request<Body> {
    bearer(req("GET", path), token).body(Body::empty()).unwrap()
}

fn random_token(i: usize) -> String {
    format!("fst_{i:064x}")
}

fn limited_yaml() -> String {
    config_yaml().replace(
        "platform:\n  store: memory",
        &format!("limits: {{tokenFailuresPerMinute: {LIMIT}}}\nplatform:\n  store: memory"),
    )
}

fn limited_app() -> TestApp {
    TestApp::with_config(
        &limited_yaml(),
        FakeKnobs::default(),
        FakeProxy::new(Mode::Accept),
    )
}

/// Uses up the limit of `ip` for API tokens; the last answer is 429.
async fn exhaust(app: &TestApp, ip: [u8; 4]) {
    let mut last = StatusCode::OK;
    for i in 0..=LIMIT {
        let r = with_token("/api/v1/sessions", &random_token(i));
        last = app.send(from(ip, r)).await.0;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
}

/// The lookups of random credentials are limited per address on every route that makes them,
/// whatever it answers.
#[tokio::test]
async fn random_credentials_are_limited_before_the_lookup_on_every_route() {
    let (app, sessions, tokens) = oidc_app();
    app.scoped_token("real", "user", "web").await;
    let count = || {
        sessions.session.load(SeqCst)
            + sessions.delete.load(SeqCst)
            + sessions.take.load(SeqCst)
            + tokens.by_hash.load(SeqCst)
    };
    let session = format!(
        "/cdp/{}/json/version",
        faststeer_core::ids::SessionId::generate()
    );
    let mut routes: Vec<(&str, String, &str)> = vec![
        ("POST", "/auth/logout".into(), "__Host-franshub_session"),
        ("GET", "/auth/callback".into(), "__Host-franshub_login"),
    ];
    for path in [
        "/r/build-1",
        "/api/v1/me",
        "/api/v1/info",
        "/api/v1/sessions",
        "/api/v1/teams",
        "/api/v1/tokens",
    ] {
        routes.push(("GET", path.into(), "__Host-franshub_session"));
        routes.push(("GET", path.into(), ""));
    }
    for (method, path) in [
        ("GET", session.as_str()),
        ("GET", "/cdp"),
        ("GET", "/playwright?browser=chromium"),
        ("POST", "/mcp"),
    ] {
        routes.push((method, path.into(), ""));
    }
    for (n, (method, path, cookie)) in routes.iter().enumerate() {
        let before = count();
        let mut last = StatusCode::OK;
        for i in 0..FLOOD {
            let i = n * FLOOD + i;
            let uri = match *cookie {
                "__Host-franshub_login" => format!("{path}?code=x&state={}", secret(1_000_000 + i)),
                _ => path.clone(),
            };
            let b = match path.starts_with("/playwright") || path == "/cdp" {
                true => ws(&uri),
                false => req(method, &uri).header("x-franshub-request", "1"),
            };
            let b = match *cookie {
                "" => bearer(b, &random_token(i)),
                c => b.header(header::COOKIE, format!("{c}={}", secret(i))),
            };
            let r = b.body(Body::empty()).unwrap();
            last = app.send(from([203, 0, 113, n as u8], r)).await.0;
        }
        let lookups = count() - before;
        assert!(
            (1..=LIMIT + 1).contains(&lookups),
            "{method} {path} {cookie}: {lookups} lookups"
        );
        // The short link sends everybody without a principal to the sign-in.
        assert!(
            last == StatusCode::TOO_MANY_REQUESTS || path == "/r/build-1",
            "{method} {path} {cookie}: {last}"
        );
    }
}

/// Requests that hold a valid credential for long (queue, start, control connection) are not
/// failures, however many run at once.
#[tokio::test]
async fn waiting_requests_with_a_valid_token_are_not_failures() {
    let yaml = yaml_with(
        "    maxSessionsPerUser: 1000\n    queue:\n      maxLength: 100\n      maxWaitSeconds: 1\n",
    )
    .replace(
        "platform:\n  store: memory",
        "limits: {createsPerSecond: 1000, createsBurst: 1000, tokenFailuresPerMinute: 5}\nplatform:\n  store: memory",
    );
    let app = Arc::new(TestApp::with_config(
        &yaml,
        FakeKnobs::default(),
        FakeProxy::new(Mode::Accept),
    ));
    let tasks: Vec<_> = (0..30)
        .map(|_| {
            let app = app.clone();
            tokio::spawn(async move {
                let r = bearer(req("POST", "/api/v1/sessions"), CI_TOKEN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(json_body(serde_json::json!({"waitSeconds": 1})))
                    .unwrap();
                app.send(from(SHARED, r)).await
            })
        })
        .collect();
    for t in tasks {
        let (s, _, body) = t.await.unwrap();
        assert!(
            !body.contains("failed authentication attempts"),
            "{s} {body}"
        );
    }
}

/// Failures of one client do not refuse the credentials that others behind the same address
/// use; a credential that is new there waits for the limit.
#[tokio::test]
async fn credentials_in_use_pass_over_the_limit_of_their_address() {
    let app = limited_app();
    let managed = app.scoped_token("ci", "user", "web").await;
    let get = |t: &str| from(SHARED, with_token("/api/v1/sessions", t));
    assert_eq!(app.send(get(&managed)).await.0, StatusCode::OK);
    exhaust(&app, SHARED).await;
    for _ in 0..20 {
        assert_eq!(app.send(get(&managed)).await.0, StatusCode::OK);
    }
    let (s, h, _) = app.send(get(CI_TOKEN)).await;
    assert_eq!(
        s,
        StatusCode::TOO_MANY_REQUESTS,
        "not used from here before"
    );
    assert!(h.contains_key(header::RETRY_AFTER));
    let r = from(OTHER, with_token("/api/v1/sessions", CI_TOKEN));
    assert_eq!(app.send(r).await.0, StatusCode::OK);
}

/// Skipping the limit does not skip the check.
#[tokio::test]
async fn a_revoked_credential_does_not_pass() {
    let app = limited_app();
    let managed = app.scoped_token("ci", "user", "web").await;
    let get = || from(SHARED, with_token("/api/v1/sessions", &managed));
    assert_eq!(app.send(get()).await.0, StatusCode::OK);
    exhaust(&app, SHARED).await;
    let id = app.tokens.list().await.unwrap()[0].id;
    let r = bearer(req("DELETE", &format!("/api/v1/tokens/{id}")), ADMIN_TOKEN)
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.send(from(OTHER, r)).await.0, StatusCode::OK);
    assert_eq!(app.send(get()).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(app.send(get()).await.0, StatusCode::TOO_MANY_REQUESTS);
}

/// The session id is not a secret: requests with it cannot refuse the session token, and a token
/// just handed out attaches from the address that got it, also over the limit.
#[tokio::test]
async fn the_holder_of_a_session_token_is_not_refused_for_requests_of_others() {
    let app = limited_app();
    let (id, token, _) = create_cdp(&app, CI_TOKEN, serde_json::json!({"team": "web"})).await;
    let path = format!("/cdp/{id}/json/version");
    for i in 0..12 {
        let r = match i % 2 {
            0 => req("GET", &path).body(Body::empty()).unwrap(),
            _ => with_token(
                &path,
                faststeer_core::ids::SessionToken::generate().expose(),
            ),
        };
        app.send(from([203, 0, 113, 5], r)).await;
    }
    let holder = from(OTHER, with_token(&path, &token));
    assert_eq!(app.send(holder).await.0, StatusCode::OK);

    for _ in 0..=LIMIT {
        app.send(req("GET", &path).body(Body::empty()).unwrap())
            .await;
    }
    let (s, _, _) = app
        .send(req("GET", &path).body(Body::empty()).unwrap())
        .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(app.send(with_token(&path, &token)).await.0, StatusCode::OK);
}

/// A new sign-in and a new API token work from the address that got them, also over its limit.
#[tokio::test]
async fn new_credentials_pass_over_the_limit_of_the_address_that_got_them() {
    let app = limited_app();
    let create = bearer(req("POST", "/api/v1/tokens"), CI_TOKEN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(json_body(
            serde_json::json!({"name": "new", "role": "user", "scopes": ["web"]}),
        ))
        .unwrap();
    let (s, _, text) = app.send(from(SHARED, create)).await;
    assert_eq!(s, StatusCode::CREATED, "{text}");
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let token = v["token"].as_str().unwrap();
    exhaust(&app, SHARED).await;
    let get = |t: &str| from(SHARED, with_token("/api/v1/sessions", t));
    assert_eq!(app.send(get(token)).await.0, StatusCode::OK);
    assert_eq!(
        app.send(get(ADMIN_TOKEN)).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );

    let (app, sessions, _) = oidc_app();
    let mut answer = axum::http::HeaderMap::new();
    for c in [
        "__Host-franshub_login=; Path=/; Max-Age=0".to_string(),
        format!("__Host-franshub_session={}; Path=/; Secure", secret(1)),
    ] {
        answer.append(header::SET_COOKIE, c.parse().unwrap());
    }
    faststeer_server::session_auth::remember_sign_in(&app.state, SHARED.into(), &answer);
    exhaust(&app, SHARED).await;
    let me = |i: usize| {
        let r = req("GET", "/api/v1/me")
            .header(
                header::COOKIE,
                format!("__Host-franshub_session={}", secret(i)),
            )
            .body(Body::empty())
            .unwrap();
        from(SHARED, r)
    };
    assert_eq!(app.send(me(2)).await.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(sessions.session.load(SeqCst), 0);
    // It is looked up; here the store does not know it.
    assert_eq!(app.send(me(1)).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(sessions.session.load(SeqCst), 1);
}

/// Tokens that a token created share its limit of creates.
#[tokio::test]
async fn a_chain_of_tokens_has_one_limit_of_creates() {
    let app = TestApp::with_config(
        &config_yaml().replace(
            "platform:\n  store: memory",
            "limits: {createsPerSecond: 1, createsBurst: 3}\nplatform:\n  store: memory",
        ),
        FakeKnobs::default(),
        FakeProxy::new(Mode::Accept),
    );
    let mut by = CI_TOKEN.to_string();
    for i in 0..3 {
        let (s, b) = create_token(&app, &by, &format!("t{i}")).await;
        assert_eq!(s, StatusCode::CREATED, "{b}");
        by = b["token"].as_str().unwrap().to_string();
    }
    let (s, b) = create_token(&app, &by, "t3").await;
    assert_eq!(
        (s, &b["code"]),
        (StatusCode::TOO_MANY_REQUESTS, &"rate_limited".into()),
        "{b}"
    );
}

/// Releasing a user name ends what the person had, unless it stays the same person.
#[tokio::test]
async fn releasing_a_name_revokes_the_tokens_of_the_person() {
    use faststeer_server::cli::end_access;
    let stores = Stores::memory();
    let now = Utc::now();
    let mut ids = Vec::new();
    for (name, by, parent) in [
        ("a", "alice\u{1f}user", None),
        ("child", "a\u{1f}apiToken", Some(0)),
        ("of-token", "alice\u{1f}token", None),
        ("old", "alice", None),
        ("b", "bob\u{1f}user", None),
    ] {
        let t = ApiToken {
            id: uuid::Uuid::now_v7(),
            name: name.into(),
            sha256: franshub_auth::hash_token(name),
            role: "user".into(),
            scopes: vec!["web".into()],
            global: false,
            description: None,
            created_by: by.into(),
            created_at: now,
            expires_at: now + chrono::Duration::days(1),
            last_used_at: None,
            revoked_at: None,
            revoked: false,
            parent_id: parent.map(|i: usize| ids[i]),
        };
        ids.push(t.id);
        assert!(stores.tokens.create(&t, now).await.unwrap());
    }
    let active = || async {
        let all = stores.tokens.list_all().await.unwrap();
        let mut n: Vec<String> = all
            .into_iter()
            .filter(|t| !t.revoked)
            .map(|t| t.name)
            .collect();
        n.sort();
        n
    };
    let none = StaticTokens::default();
    end_access(&stores, &none, "alice", true).await.unwrap();
    assert_eq!(active().await.len(), 5);

    let catalog = Arc::new(setup::catalog().unwrap());
    let policy = AccessPolicy::parse(catalog, "bindings: []\n").unwrap();
    let statics = StaticTokens::parse("alice:user:0123456789abcdef-alice\n", &policy).unwrap();
    let done = end_access(&stores, &statics, "alice", false).await.unwrap();
    assert_eq!((done.tokens, done.unclear.len()), (2, 1));
    assert_eq!(done.subjects.len(), 2);
    assert_eq!(active().await, ["b", "of-token", "old"]);
    let done = end_access(&stores, &none, "alice", false).await.unwrap();
    assert_eq!((done.tokens, done.unclear.len()), (1, 0));
    assert_eq!(active().await, ["b", "of-token"]);
}

async fn names(app: &TestApp, token: &str) -> Vec<String> {
    let (s, _, text) = app.send(with_token("/api/v1/tokens", token)).await;
    assert_eq!(s, StatusCode::OK, "{text}");
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    v["tokens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect()
}

async fn create_token(app: &TestApp, by: &str, name: &str) -> (StatusCode, serde_json::Value) {
    let r = bearer(req("POST", "/api/v1/tokens"), by)
        .header(header::CONTENT_TYPE, "application/json")
        .body(json_body(
            serde_json::json!({"name": name, "role": "user", "scopes": ["web"]}),
        ))
        .unwrap();
    let (s, _, text) = app.send(r).await;
    (s, serde_json::from_str(&text).unwrap())
}

/// `user` manages its own API tokens, `lead` those of its team.
#[tokio::test]
async fn a_user_manages_own_tokens_and_a_lead_those_of_the_team() {
    let app = TestApp::with_config(
        &two_teams(),
        FakeKnobs::default(),
        FakeProxy::new(Mode::Accept),
    );
    let user = app.scoped_token("web-user", "user", "web").await;
    let lead = app.scoped_token("web-lead", "lead", "web").await;
    app.scoped_token("data-user", "user", "data").await;
    let (s, child) = create_token(&app, &user, "child").await;
    assert_eq!(s, StatusCode::CREATED, "{child}");

    let mut own = names(&app, &user).await;
    own.sort();
    assert_eq!(own, ["child", "web-user"]);
    let mut team = names(&app, &lead).await;
    team.sort();
    assert_eq!(team, ["child", "web-lead", "web-user"]);

    let id_of = |name: &'static str| {
        let app = &app;
        async move {
            let all = app.tokens.list().await.unwrap();
            all.iter().find(|t| t.name == name).unwrap().id
        }
    };
    let delete = |id: uuid::Uuid, by: &str| {
        bearer(req("DELETE", &format!("/api/v1/tokens/{id}")), by)
            .body(Body::empty())
            .unwrap()
    };
    let (lead_id, child_id) = (id_of("web-lead").await, id_of("child").await);
    assert_eq!(
        app.send(delete(lead_id, &user)).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(app.send(delete(child_id, &user)).await.0, StatusCode::OK);
    let user_id = id_of("web-user").await;
    assert_eq!(app.send(delete(user_id, &lead)).await.0, StatusCode::OK);
}

/// Managed tokens have a limit of creates like sessions, and caps.
#[tokio::test]
async fn managed_tokens_are_limited() {
    let app = TestApp::with_config(
        &config_yaml().replace(
            "platform:\n  store: memory",
            "limits: {createsPerSecond: 1, createsBurst: 3, tokensPerCreator: 100}\nplatform:\n  store: memory",
        ),
        FakeKnobs::default(),
        FakeProxy::new(Mode::Accept),
    );
    for i in 0..3 {
        assert_eq!(
            create_token(&app, CI_TOKEN, &format!("t{i}")).await.0,
            StatusCode::CREATED
        );
    }
    let (s, b) = create_token(&app, CI_TOKEN, "t3").await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{b}");
    assert_eq!(b["code"], "rate_limited");
    // Listing and another principal are not affected.
    assert_eq!(names(&app, CI_TOKEN).await.len(), 3);
    assert_eq!(
        create_token(&app, ADMIN_TOKEN, "t3").await.0,
        StatusCode::CREATED
    );

    let app = TestApp::with_config(
        &config_yaml().replace(
            "platform:\n  store: memory",
            "limits: {tokensPerCreator: 2}\nplatform:\n  store: memory",
        ),
        FakeKnobs::default(),
        FakeProxy::new(Mode::Accept),
    );
    for i in 0..2 {
        create_token(&app, CI_TOKEN, &format!("t{i}")).await;
    }
    let (s, b) = create_token(&app, CI_TOKEN, "t2").await;
    assert_eq!(
        (s, &b["code"]),
        (StatusCode::TOO_MANY_REQUESTS, &"token_limit".into()),
        "{b}"
    );
}

/// The platform binds a user name to the first subject that signs in with it.
#[tokio::test]
async fn a_user_name_belongs_to_one_subject() {
    let (app, _, _) = oidc_app();
    let rt = app.state.platform.oidc().unwrap();
    assert!(rt.owns_name("faststeer", "alice", "1").await.unwrap());
    assert!(rt.owns_name("faststeer", "alice", "1").await.unwrap());
    assert!(!rt.owns_name("faststeer", "alice", "2").await.unwrap());
    assert!(rt.release_name("alice").await.unwrap());
    assert!(rt.owns_name("faststeer", "alice", "2").await.unwrap());
}

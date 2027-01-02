//! `KubeSecretStore` against a stateful fake Secret API (create, get, list by label, replace
//! with `resourceVersion`, delete with preconditions).

use super::*;
use franshub_oidc::session::digest;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::Mutex as StdMutex;

const BASE: &str = "/api/v1/namespaces/fs/secrets";

#[derive(Default)]
struct FakeSecrets {
    items: BTreeMap<String, Value>,
    rv: u64,
    uid: u64,
    /// Replaces that answer 409 before touching anything (after bumping the stored version).
    conflicts: usize,
    fail_creates: bool,
    /// Reads of single Secrets by name.
    gets: BTreeMap<String, usize>,
}

impl FakeSecrets {
    fn counted_get(&mut self, name: &str) -> Option<&Value> {
        *self.gets.entry(name.to_string()).or_default() += 1;
        self.items.get(name)
    }
}

type Shared = Arc<StdMutex<FakeSecrets>>;

fn status(code: u16, reason: &str) -> (u16, Value) {
    (
        code,
        json!({"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": reason, "code": code,
               "message": "secrets \"fs-ses-0123\" failed"}),
    )
}

fn matches(item: &Value, selector: &str) -> bool {
    selector.split(',').all(|kv| {
        let (k, v) = kv.split_once('=').unwrap();
        item["metadata"]["labels"][k] == v
    })
}

fn handle(s: &Shared, method: &str, path: &str, query: &str, body: Value) -> (u16, Value) {
    let mut f = s.lock().unwrap();
    let name = path
        .strip_prefix(BASE)
        .unwrap_or("")
        .trim_start_matches('/')
        .to_string();
    match (method, name.is_empty()) {
        ("POST", true) => {
            if f.fail_creates {
                return status(500, "InternalError");
            }
            let n = body["metadata"]["name"].as_str().unwrap().to_string();
            if f.items.contains_key(&n) {
                return status(409, "AlreadyExists");
            }
            f.rv += 1;
            f.uid += 1;
            let mut v = body;
            v["metadata"]["resourceVersion"] = json!(f.rv.to_string());
            v["metadata"]["uid"] = json!(format!("uid-{}", f.uid));
            f.items.insert(n, v.clone());
            (201, v)
        }
        ("GET", true) => {
            let sel = query
                .split('&')
                .find_map(|p| p.strip_prefix("labelSelector="))
                .map(|s| {
                    s.replace("%3D", "=")
                        .replace("%2C", ",")
                        .replace("%2F", "/")
                })
                .unwrap_or_default();
            let items: Vec<Value> = f
                .items
                .values()
                .filter(|i| matches(i, &sel))
                .cloned()
                .collect();
            (
                200,
                json!({"apiVersion": "v1", "kind": "SecretList", "metadata": {"resourceVersion": f.rv.to_string()}, "items": items}),
            )
        }
        ("GET", false) => match f.counted_get(&name) {
            Some(v) => (200, v.clone()),
            None => status(404, "NotFound"),
        },
        ("PUT", false) => {
            let Some(cur) = f.items.get(&name).cloned() else {
                return status(404, "NotFound");
            };
            if f.conflicts > 0 {
                f.conflicts -= 1;
                f.rv += 1;
                let rv = f.rv.to_string();
                f.items.get_mut(&name).unwrap()["metadata"]["resourceVersion"] = json!(rv);
                return status(409, "Conflict");
            }
            if body["metadata"]["resourceVersion"] != cur["metadata"]["resourceVersion"] {
                return status(409, "Conflict");
            }
            f.rv += 1;
            let mut v = body;
            v["metadata"]["resourceVersion"] = json!(f.rv.to_string());
            v["metadata"]["uid"] = cur["metadata"]["uid"].clone();
            f.items.insert(name, v.clone());
            (200, v)
        }
        ("DELETE", false) => {
            let Some(cur) = f.items.get(&name).cloned() else {
                return status(404, "NotFound");
            };
            let pre = &body["preconditions"];
            if (!pre["uid"].is_null() && pre["uid"] != cur["metadata"]["uid"])
                || (!pre["resourceVersion"].is_null()
                    && pre["resourceVersion"] != cur["metadata"]["resourceVersion"])
            {
                return status(409, "Conflict");
            }
            f.items.remove(&name);
            (
                200,
                json!({"kind": "Status", "apiVersion": "v1", "status": "Success", "code": 200}),
            )
        }
        _ => status(405, "MethodNotAllowed"),
    }
}

async fn store() -> (KubeSecretStore, Shared) {
    let shared: Shared = Arc::default();
    (store_on(shared.clone()).await, shared)
}

/// A store (one replica) on the fake `shared`.
async fn store_on(shared: Shared) -> KubeSecretStore {
    let s2 = shared.clone();
    let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
        let s = s2.clone();
        async move {
            let method = req.method().to_string();
            let path = req.uri().path().to_string();
            let query = req.uri().query().unwrap_or("").to_string();
            let bytes = axum::body::to_bytes(req.into_body(), usize::MAX)
                .await
                .unwrap_or_default();
            let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            let (code, v) = handle(&s, &method, &path, &query, body);
            (
                axum::http::StatusCode::from_u16(code).unwrap(),
                axum::Json(v),
            )
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client =
        Client::try_from(kube::Config::new(format!("http://{addr}").parse().unwrap())).unwrap();
    KubeSecretStore::new(client, "fs", "faststeer")
}

fn token(name: &str, now: DateTime<Utc>, days: i64) -> ApiToken {
    ApiToken {
        id: Uuid::new_v4(),
        name: name.into(),
        sha256: sha256_hex(&Uuid::new_v4().to_string()),
        role: "admin".into(),
        scopes: vec!["*".into()],
        global: false,
        description: Some("ci".into()),
        created_by: "alice@example.com".into(),
        created_at: now,
        expires_at: now + chrono::Duration::days(days),
        last_used_at: None,
        revoked_at: None,
        revoked: false,
        parent_id: None,
    }
}

fn now() -> DateTime<Utc> {
    franshub_auth::stored_precision(Utc::now())
}

#[tokio::test]
async fn token_round_trip() {
    let (s, shared) = store().await;
    let at = now();
    let a = token("ci", at, 30);
    assert!(TokenStore::create(&s, &a, at).await.unwrap());
    assert_eq!(s.by_hash(&a.sha256).await.unwrap().unwrap(), a);
    assert_eq!(TokenStore::get(&s, a.id).await.unwrap().unwrap(), a);
    assert!(s.by_hash(&"0".repeat(64)).await.unwrap().is_none());
    assert!(s.by_hash("not-a-hash").await.unwrap().is_none());
    assert!(TokenStore::get(&s, Uuid::new_v4()).await.unwrap().is_none());
    {
        let f = shared.lock().unwrap();
        let sec = &f.items[&format!("fs-tok-{}", a.sha256)];
        assert_eq!(sec["metadata"]["labels"][label::STORE], "token");
        assert_eq!(sec["metadata"]["labels"][label::INSTANCE], "faststeer");
        assert_eq!(sec["metadata"]["labels"][label::TOKEN_ID], a.id.to_string());
        assert_eq!(sec["type"], "Opaque");
        assert!(
            f.items
                .contains_key(&format!("fs-tokname-{}", sha256_hex("ci")))
        );
    }

    let b = token("nightly", at + chrono::Duration::seconds(1), 30);
    assert!(TokenStore::create(&s, &b, at).await.unwrap());
    let names: Vec<String> = TokenStore::list(&s)
        .await
        .unwrap()
        .into_iter()
        .map(|t| t.name)
        .collect();
    assert_eq!(names, ["nightly", "ci"], "newest first");
    assert!(s.has_any().await.unwrap());
    assert_eq!(s.count_active(at).await.unwrap(), 2);

    s.touch(a.id, at).await.unwrap();
    assert_eq!(
        TokenStore::get(&s, a.id)
            .await
            .unwrap()
            .unwrap()
            .last_used_at,
        Some(at)
    );
    s.touch(a.id, at + chrono::Duration::seconds(30))
        .await
        .unwrap();
    assert_eq!(
        TokenStore::get(&s, a.id)
            .await
            .unwrap()
            .unwrap()
            .last_used_at,
        Some(at),
        "touches are recorded at most once a minute"
    );
    s.touch(a.id, at + chrono::Duration::seconds(61))
        .await
        .unwrap();
    assert_eq!(
        TokenStore::get(&s, a.id)
            .await
            .unwrap()
            .unwrap()
            .last_used_at,
        Some(at + chrono::Duration::seconds(61))
    );

    let later = at + chrono::Duration::seconds(5);
    assert!(s.revoke(a.id, later).await.unwrap());
    assert!(!s.revoke(a.id, later).await.unwrap(), "already revoked");
    assert!(!s.revoke(Uuid::new_v4(), later).await.unwrap());
    let r = TokenStore::get(&s, a.id).await.unwrap().unwrap();
    assert!(r.revoked && r.revoked_at == Some(later));
    assert_eq!(s.count_active(later).await.unwrap(), 1);
    assert!(
        !shared
            .lock()
            .unwrap()
            .items
            .contains_key(&format!("fs-tokname-{}", sha256_hex("ci"))),
        "revoking frees the name"
    );
    let a2 = token("ci", later, 30);
    assert!(TokenStore::create(&s, &a2, later).await.unwrap());
}

#[tokio::test]
async fn token_names_are_unique_among_active_tokens() {
    let (s, _) = store().await;
    let at = now();
    let a = token("ci", at, 1);
    assert!(TokenStore::create(&s, &a, at).await.unwrap());
    assert!(
        !TokenStore::create(&s, &token("ci", at, 1), at)
            .await
            .unwrap()
    );
    // After a's expiry the name is free; a is retired with revoked_at = its expiry.
    let after = a.expires_at + chrono::Duration::seconds(1);
    let b = token("ci", after, 1);
    assert!(TokenStore::create(&s, &b, after).await.unwrap());
    let a_now = TokenStore::get(&s, a.id).await.unwrap().unwrap();
    assert_eq!(a_now.revoked_at, Some(a.expires_at));
    assert!(!a_now.revoked);
    assert!(
        !s.revoke(a.id, after).await.unwrap(),
        "expired tokens cannot be revoked"
    );

    // A duplicate hash fails and leaves the name free.
    let mut dup = token("other", after, 1);
    dup.sha256 = b.sha256.clone();
    let e = TokenStore::create(&s, &dup, after).await.unwrap_err();
    assert_eq!(e.to_string(), "duplicate token");
    assert!(
        TokenStore::create(&s, &token("other", after, 1), after)
            .await
            .unwrap()
    );

    let mut bad = token("x", at, 1);
    bad.sha256 = "ABC".into();
    assert!(TokenStore::create(&s, &bad, at).await.is_err());
}

#[tokio::test]
async fn only_ended_tokens_are_deleted_one_by_one() {
    let (s, shared) = store().await;
    let at = now();
    let a = token("a", at, 1);
    let b = token("b", at, 30);
    for t in [&a, &b] {
        assert!(TokenStore::create(&s, t, at).await.unwrap());
    }
    assert!(!s.delete_ended(a.id, at).await.unwrap());
    assert!(!s.delete_ended(Uuid::new_v4(), at).await.unwrap());
    assert!(s.delete_ended(a.id, a.expires_at).await.unwrap());
    assert!(s.revoke(b.id, at).await.unwrap());
    assert!(s.delete_ended(b.id, at).await.unwrap());
    assert!(s.list_all().await.unwrap().is_empty());
    assert!(shared.lock().unwrap().items.is_empty(), "no name claims");
}

#[tokio::test]
async fn token_purge() {
    let (s, _) = store().await;
    let at = now();
    let old = token("old", at - chrono::Duration::days(100), 1);
    let live = token("live", at, 30);
    let revoked = token("revoked", at, 30);
    for t in [&old, &live, &revoked] {
        assert!(TokenStore::create(&s, t, t.created_at).await.unwrap());
    }
    assert!(s.revoke(revoked.id, at).await.unwrap());
    assert_eq!(
        s.purge_inactive_before(at - chrono::Duration::days(1))
            .await
            .unwrap(),
        1
    );
    assert!(TokenStore::get(&s, old.id).await.unwrap().is_none());
    assert_eq!(
        s.purge_inactive_before(at + chrono::Duration::seconds(1))
            .await
            .unwrap(),
        1
    );
    let left: Vec<String> = TokenStore::list(&s)
        .await
        .unwrap()
        .into_iter()
        .map(|t| t.name)
        .collect();
    assert_eq!(left, ["live"]);
    // The purged token's name can be used again.
    assert!(
        TokenStore::create(&s, &token("old", at, 1), at)
            .await
            .unwrap()
    );
}

fn session_record(at: DateTime<Utc>) -> SessionRecord {
    SessionRecord {
        name: "alice@example.com".into(),
        groups: vec!["qa".into()],
        created_at: at,
        last_seen: at,
        id_token: Some("eyJhbGciOi.secret-id-token.sig".into()),
    }
}

#[tokio::test]
async fn sign_in_sessions() {
    let (s, shared) = store().await;
    let at = now();
    let key = digest("cookie-value");
    let exp = at + chrono::Duration::hours(1);
    s.create_session(&key, &session_record(at), exp)
        .await
        .unwrap();
    assert_eq!(s.session(&key).await.unwrap().unwrap(), session_record(at));
    assert!(s.session(&digest("other")).await.unwrap().is_none());
    assert!(s.session("bad").await.unwrap().is_none());
    assert!(
        s.create_session("bad", &session_record(at), exp)
            .await
            .is_err()
    );

    // Touches only move forward; a conflicting write is retried.
    let later = at + chrono::Duration::minutes(5);
    shared.lock().unwrap().conflicts = 2;
    s.touch_session(&key, later, exp + chrono::Duration::minutes(5))
        .await
        .unwrap();
    s.touch_session(&key, at, at).await.unwrap();
    assert_eq!(s.session(&key).await.unwrap().unwrap().last_seen, later);
    {
        let f = shared.lock().unwrap();
        let sec = &f.items[&format!("fs-ses-{key}")];
        assert_eq!(
            sec["metadata"]["annotations"][EXPIRES_AT],
            format_time(exp + chrono::Duration::minutes(5))
        );
        assert_eq!(sec["metadata"]["labels"][label::STORE], "session");
    }
    shared.lock().unwrap().conflicts = CAS_ATTEMPTS;
    assert!(
        s.touch_session(&key, later + chrono::Duration::minutes(1), exp)
            .await
            .is_err()
    );

    let r = s.delete_session(&key).await.unwrap().unwrap();
    assert_eq!(r.name, "alice@example.com");
    assert!(s.delete_session(&key).await.unwrap().is_none());
    s.touch_session(&key, later, exp).await.unwrap();
    assert!(
        s.session(&key).await.unwrap().is_none(),
        "a touch does not recreate"
    );

    // Oversized records are refused.
    let mut big = session_record(at);
    big.groups = vec!["g".repeat(1024); 200];
    let e = s.create_session(&key, &big, exp).await.unwrap_err();
    assert!(e.to_string().contains("limit of 131072"), "{e}");
}

fn login() -> PendingLogin {
    PendingLogin {
        nonce: "n".into(),
        verifier: "v".into(),
        return_to: "/sessions".into(),
        browser: digest("login-cookie"),
    }
}

#[tokio::test]
async fn pending_logins_are_single_use_bounded_and_purged() {
    let (s, shared) = store().await;
    let s = s.with_max_logins(2);
    let at = now();
    let k1 = digest("state-1");
    s.put_login(&k1, &login(), at + chrono::Duration::minutes(10))
        .await
        .unwrap();
    let (a, b) = tokio::join!(s.take_login(&k1, at), s.take_login(&k1, at));
    assert_eq!(
        [a.unwrap(), b.unwrap()]
            .iter()
            .filter(|x| x.is_some())
            .count(),
        1,
        "only one caller gets a pending login"
    );
    assert!(s.take_login(&k1, at).await.unwrap().is_none());

    let k2 = digest("state-2");
    s.put_login(&k2, &login(), at - chrono::Duration::seconds(1))
        .await
        .unwrap();
    assert!(s.take_login(&k2, at).await.unwrap().is_none(), "expired");
    assert!(
        !shared
            .lock()
            .unwrap()
            .items
            .contains_key(&format!("fs-login-{k2}")),
        "taken anyway"
    );

    // Bound: two live logins fill the store; an expired one is purged to make room.
    let exp = at + chrono::Duration::minutes(10);
    s.put_login(&digest("a"), &login(), at - chrono::Duration::seconds(1))
        .await
        .unwrap();
    s.put_login(&digest("b"), &login(), exp).await.unwrap();
    s.put_login(&digest("c"), &login(), exp).await.unwrap();
    let e = s.put_login(&digest("d"), &login(), exp).await.unwrap_err();
    assert_eq!(e.to_string(), "too many pending logins");

    s.create_session(
        &digest("s1"),
        &session_record(at),
        at - chrono::Duration::seconds(1),
    )
    .await
    .unwrap();
    s.create_session(&digest("s2"), &session_record(at), exp)
        .await
        .unwrap();
    assert_eq!(
        s.purge_expired(at + chrono::Duration::minutes(11))
            .await
            .unwrap(),
        4
    );
    assert!(s.purge().await.unwrap() == 0);
}

#[tokio::test]
async fn errors_name_no_secret_and_no_key() {
    let (s, shared) = store().await;
    shared.lock().unwrap().fail_creates = true;
    let key = digest("cookie-value");
    let e = s
        .create_session(&key, &session_record(now()), now())
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(
        e,
        "the Kubernetes API refused a Secret request (500 InternalError)"
    );
    assert!(!e.contains(&key));
    let d = format!("{s:?} {:?}", session_record(now()));
    assert!(!d.contains("secret-id-token"), "{d}");
    // The record is stored as JSON in data.record, never in labels or annotations.
    shared.lock().unwrap().fail_creates = false;
    s.create_session(&key, &session_record(now()), now())
        .await
        .unwrap();
    let f = shared.lock().unwrap();
    let sec = &f.items[&format!("fs-ses-{key}")];
    let meta = sec["metadata"].to_string();
    assert!(!meta.contains("secret-id-token") && !meta.contains("alice"));
    assert!(sec["data"]["record"].is_string());
}

fn reads(shared: &Shared) -> usize {
    shared.lock().unwrap().gets.values().sum()
}

/// S2-09: anonymous requests with made-up sign-in cookies (or login states) cost at most one
/// Secret read per unknown key and replica within the TTL, whatever their number; existing
/// sessions are never cached, so a sign-out on another replica takes effect at once; a session
/// created on this replica is found at once even when its key was looked up as unknown before.
#[tokio::test]
async fn s2_09_unknown_cookies_are_read_once_per_key() {
    let shared: Shared = Arc::default();
    let a = store_on(shared.clone()).await;
    let b = store_on(shared.clone()).await;
    let at = now();
    let exp = at + chrono::Duration::hours(1);

    // 1000 requests over 100 random cookies: one read per cookie.
    let cookies: Vec<String> = (0..100)
        .map(|_| digest(&Uuid::new_v4().to_string()))
        .collect();
    for i in 0..1000 {
        assert!(a.session(&cookies[i % 100]).await.unwrap().is_none());
    }
    assert_eq!(reads(&shared), 100);
    assert!(shared.lock().unwrap().gets.values().all(|n| *n == 1));
    // The same for touches, deletes and login states (another cache key per kind).
    for c in &cookies {
        a.touch_session(c, at, exp).await.unwrap();
        assert!(a.delete_session(c).await.unwrap().is_none());
        assert!(a.take_login(c, at).await.unwrap().is_none());
        assert!(a.take_login(c, at).await.unwrap().is_none());
    }
    assert_eq!(reads(&shared), 200);
    // 1000 distinct cookies: never more than one read each.
    shared.lock().unwrap().gets.clear();
    for _ in 0..1000 {
        let c = digest(&Uuid::new_v4().to_string());
        assert!(a.session(&c).await.unwrap().is_none());
        assert!(a.session(&c).await.unwrap().is_none());
    }
    assert_eq!(reads(&shared), 1000);

    // A session created on this replica under a key it had looked up is found at once.
    let mine = &cookies[0];
    a.create_session(mine, &session_record(at), exp)
        .await
        .unwrap();
    assert_eq!(a.session(mine).await.unwrap().unwrap(), session_record(at));
    // Hits are never cached: every lookup reads, and a sign-out on another replica counts at
    // once.
    shared.lock().unwrap().gets.clear();
    for _ in 0..3 {
        assert!(a.session(mine).await.unwrap().is_some());
    }
    assert_eq!(reads(&shared), 3);
    assert!(b.delete_session(mine).await.unwrap().is_some());
    assert!(a.session(mine).await.unwrap().is_none());
    // A login state put on this replica is found at once too.
    a.put_login(&cookies[1], &login(), exp).await.unwrap();
    assert!(a.take_login(&cookies[1], at).await.unwrap().is_some());

    // Bearer tokens with made-up values: one read per hash; a token created here is found.
    shared.lock().unwrap().gets.clear();
    let t = token("ci", at, 30);
    for _ in 0..50 {
        assert!(a.by_hash(&t.sha256).await.unwrap().is_none());
    }
    assert_eq!(reads(&shared), 1);
    assert!(a.create(&t, at).await.unwrap());
    assert_eq!(a.by_hash(&t.sha256).await.unwrap().unwrap().id, t.id);
}

/// S2-09: the cache is bounded (oldest first) and its entries expire; a session created on
/// another replica under a key this replica remembered as unknown is found after the TTL.
#[tokio::test]
async fn s2_09_unknown_keys_expire_and_are_bounded() {
    let shared: Shared = Arc::default();
    let a = store_on(shared.clone())
        .await
        .with_negative_cache(Duration::from_millis(300), 10);
    let b = store_on(shared.clone()).await;
    let at = now();
    let exp = at + chrono::Duration::hours(1);
    let keys: Vec<String> = (0..11).map(|i| digest(&format!("k{i}"))).collect();
    for k in &keys {
        assert!(a.session(k).await.unwrap().is_none());
    }
    assert_eq!(reads(&shared), 11);
    // The first key was pushed out by the eleventh; the others are still remembered.
    assert!(a.session(&keys[0]).await.unwrap().is_none());
    assert!(a.session(&keys[5]).await.unwrap().is_none());
    assert_eq!(reads(&shared), 12);
    assert!(a.negative().expires.len() <= 10);

    b.create_session(&keys[5], &session_record(at), exp)
        .await
        .unwrap();
    assert!(
        a.session(&keys[5]).await.unwrap().is_none(),
        "hidden for at most the TTL"
    );
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(
        a.session(&keys[5]).await.unwrap().unwrap(),
        session_record(at)
    );
    // A zero TTL turns the cache off.
    let off = store_on(shared.clone())
        .await
        .with_negative_cache(Duration::ZERO, 10);
    shared.lock().unwrap().gets.clear();
    assert!(off.session(&keys[7]).await.unwrap().is_none());
    assert!(off.session(&keys[7]).await.unwrap().is_none());
    assert_eq!(reads(&shared), 2);
}

/// A read that raced a create on the same replica does not remember the key as unknown.
#[test]
fn s2_09_a_read_that_raced_a_create_is_not_remembered() {
    let mut n = NegativeCache::new(Duration::from_secs(30), 4);
    let t = Instant::now();
    let epoch = n.check("s:k", t).unwrap();
    n.forget("s:k");
    n.remember("s:k".into(), epoch, t);
    assert!(n.check("s:k", t).is_some());
    let epoch = n.check("s:k", t).unwrap();
    n.remember("s:k".into(), epoch, t);
    assert!(n.check("s:k", t).is_none());
    assert!(n.check("s:k", t + Duration::from_secs(31)).is_some());
}

/// A user name belongs to the first subject on every replica, per issuer and audience, until it is
/// released; the Secret carries the store labels and no name outside the record.
#[tokio::test]
async fn user_names_belong_to_their_first_subject() {
    let shared: Shared = Arc::default();
    let a = store_on(shared.clone()).await;
    let b = store_on(shared.clone()).await;
    let (iss, name) = ("https://idp.example.com", "alice@example.com");
    let claim = |s: &'static str, aud: &'static str, other: bool| {
        let store = if other { &b } else { &a };
        IdentityStore::claim_name(store, iss, aud, name, s)
    };
    let (x, y) = tokio::join!(claim("one", "", false), claim("two", "", true));
    let owner = x.unwrap();
    assert_eq!(
        owner,
        y.unwrap(),
        "one of two callers at the same time wins"
    );
    assert_eq!(claim("three", "", true).await.unwrap(), owner);
    shared.lock().unwrap().conflicts = 2;
    assert_eq!(claim("api", "api", false).await.unwrap(), "api");
    assert_eq!(claim("one", "", false).await.unwrap(), owner);
    {
        let f = shared.lock().unwrap();
        let sec = &f.items[&format!("fs-identity-{}", sha256_hex(name))];
        assert_eq!(sec["metadata"]["labels"][label::STORE], "identity");
        assert!(!sec["metadata"].to_string().contains("alice"));
    }
    assert_eq!(
        a.purge().await.unwrap(),
        0,
        "records of names do not expire"
    );
    assert_eq!(IdentityStore::release_name(&b, name).await.unwrap(), 2);
    assert_eq!(IdentityStore::release_name(&b, name).await.unwrap(), 0);
    assert_eq!(claim("new", "", false).await.unwrap(), "new");
}

#[tokio::test]
async fn sign_in_sessions_of_one_user_end_together() {
    let (s, _) = store().await;
    let exp = now() + chrono::Duration::hours(1);
    let (one, two, bob) = (digest("one"), digest("two"), digest("bob"));
    for k in [&one, &two] {
        s.create_session(k, &session_record(now()), exp)
            .await
            .unwrap();
    }
    let mut r = session_record(now());
    r.name = "bob@example.com".into();
    s.create_session(&bob, &r, exp).await.unwrap();
    let n = s.delete_sessions_of("alice@example.com").await.unwrap();
    assert_eq!(n, Some(2));
    assert!(s.session(&one).await.unwrap().is_none());
    assert!(s.session(&bob).await.unwrap().is_some());
}

//! `KubeSecretStore` (`30-interfaces.md` §10): the platform's managed-token store
//! ([`TokenStore`]), sign-in session store ([`SessionStore`]) and record of who a user name
//! belongs to ([`IdentityStore`]) on labelled Secrets, so every broker replica shares them without
//! a database.
//!
//! Layout: Secrets labelled `faststeer.franshub.io/instance` and `faststeer.franshub.io/store`;
//! `fs-tok-<token sha256>` (`store: token`, label `token-id`), `fs-tokname-<sha256 of the
//! name>` (`store: token-name`, the id of the token that holds the name, so two replicas never
//! create two active tokens with one name), `fs-ses-<key>` (`store: session`), `fs-login-<key>`
//! (`store: login`) and `fs-identity-<sha256 of the user name>` (`store: identity`, the subjects
//! that own the name, one Secret per name so that deleting it releases the name); the record is JSON in `data.record`, sessions and logins
//! carry their expiry in the `faststeer.franshub.io/expires-at` annotation. Every update is a
//! replace conditioned on `resourceVersion`, every delete carries a UID precondition. Errors and
//! logs never contain record contents or Secret names.
//!
//! Lookups by sign-in cookie, login state and managed-token hash (S2-09): every replica
//! remembers the keys the API
//! did not know for [`NEGATIVE_TTL`] (at most [`NEGATIVE_CAPACITY`] of them), so a flood of the
//! same unknown cookies costs one Secret read per key and replica, not one per request. Keys that
//! exist are never cached: a sign-out or expiry still takes effect on every replica at once. A
//! session or login created on this replica is forgotten from the cache at once (and an unknown
//! answer of a read that raced the create is not remembered); one created on another replica is
//! hidden from this one at most for the TTL, and only if this replica was asked for its key
//! before it existed: keys are SHA-256 of 256-bit random values handed out only after the
//! create, so a client cannot present one earlier.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use faststeer_core::ids::is_sha256_hex;
use faststeer_core::labels::{self, format_time, label};
use franshub_auth::{ApiToken, TokenStatus, TokenStore};
use franshub_oidc::IdentityStore;
use franshub_oidc::session::{PendingLogin, SessionRecord, SessionStore};
use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::Client;
use kube::api::{Api, DeleteParams, ListParams, PostParams, Preconditions};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Largest record stored in one Secret.
pub const MAX_RECORD_BYTES: usize = 128 * 1024;
/// Default bound on pending logins (as the platform's memory store).
pub const DEFAULT_MAX_LOGINS: u64 = 10_000;
/// Annotation with the expiry of sessions and pending logins (RFC 3339).
pub const EXPIRES_AT: &str = "faststeer.franshub.io/expires-at";

const RECORD: &str = "record";
const KIND_TOKEN: &str = "token";
const KIND_TOKEN_NAME: &str = "token-name";
const KIND_SESSION: &str = "session";
const KIND_LOGIN: &str = "login";
const KIND_IDENTITY: &str = "identity";
const CAS_ATTEMPTS: usize = 5;
const LOGIN_RECOUNT: Duration = Duration::from_secs(10);
const LIST_MAX: usize = 10_000;
/// How long a replica answers "unknown" for a key without asking the API again (S2-09).
pub const NEGATIVE_TTL: Duration = Duration::from_secs(30);
/// Most unknown keys a replica remembers; the oldest are forgotten first.
pub const NEGATIVE_CAPACITY: usize = 16_384;

/// Unknown store keys with their expiry, oldest first (every entry has the same TTL).
struct NegativeCache {
    ttl: Duration,
    capacity: usize,
    expires: HashMap<String, Instant>,
    order: VecDeque<(String, Instant)>,
    /// Bumped by every create on this replica; a read that started before one does not
    /// remember its "unknown".
    epoch: u64,
}

impl NegativeCache {
    fn new(ttl: Duration, capacity: usize) -> Self {
        Self {
            ttl,
            capacity: capacity.max(1),
            expires: HashMap::new(),
            order: VecDeque::new(),
            epoch: 0,
        }
    }

    fn pop_front(&mut self) {
        if let Some((k, at)) = self.order.pop_front()
            && self.expires.get(&k) == Some(&at)
        {
            self.expires.remove(&k);
        }
    }

    fn expire(&mut self, now: Instant) {
        while self.order.front().is_some_and(|(_, at)| *at <= now) {
            self.pop_front();
        }
    }

    /// `None` when `key` is known to be unknown, else the epoch to pass to [`Self::remember`].
    fn check(&mut self, key: &str, now: Instant) -> Option<u64> {
        self.expire(now);
        if self.expires.contains_key(key) {
            None
        } else {
            Some(self.epoch)
        }
    }

    fn remember(&mut self, key: String, epoch: u64, now: Instant) {
        if epoch != self.epoch || self.ttl.is_zero() {
            return;
        }
        self.expire(now);
        if self.expires.contains_key(&key) {
            return;
        }
        while self.expires.len() >= self.capacity || self.order.len() >= 2 * self.capacity {
            self.pop_front();
        }
        let at = now + self.ttl;
        self.expires.insert(key.clone(), at);
        self.order.push_back((key, at));
    }

    fn forget(&mut self, key: &str) {
        self.epoch = self.epoch.wrapping_add(1);
        self.expires.remove(key);
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredToken {
    id: Uuid,
    name: String,
    sha256: String,
    role: String,
    scopes: Vec<String>,
    global: bool,
    description: Option<String>,
    created_by: String,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    last_used_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    revoked: bool,
    parent_id: Option<Uuid>,
}

impl From<&ApiToken> for StoredToken {
    fn from(t: &ApiToken) -> Self {
        Self {
            id: t.id,
            name: t.name.clone(),
            sha256: t.sha256.clone(),
            role: t.role.clone(),
            scopes: t.scopes.clone(),
            global: t.global,
            description: t.description.clone(),
            created_by: t.created_by.clone(),
            created_at: t.created_at,
            expires_at: t.expires_at,
            last_used_at: t.last_used_at,
            revoked_at: t.revoked_at,
            revoked: t.revoked,
            parent_id: t.parent_id,
        }
    }
}

impl From<StoredToken> for ApiToken {
    fn from(t: StoredToken) -> Self {
        Self {
            id: t.id,
            name: t.name,
            sha256: t.sha256,
            role: t.role,
            scopes: t.scopes,
            global: t.global,
            description: t.description,
            created_by: t.created_by,
            created_at: t.created_at,
            expires_at: t.expires_at,
            last_used_at: t.last_used_at,
            revoked_at: t.revoked_at,
            revoked: t.revoked,
            parent_id: t.parent_id,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct NameClaim {
    id: Uuid,
}

/// Who owns a user name, by issuer and audience ([`IdentityStore`]).
#[derive(Default, Serialize, Deserialize)]
struct StoredIdentity {
    name: String,
    subjects: Vec<StoredSubject>,
}

#[derive(Serialize, Deserialize)]
struct StoredSubject {
    issuer: String,
    audience: String,
    /// SHA-256 of the subject.
    subject: String,
}

#[derive(Default)]
struct LoginCount {
    count: u64,
    at: Option<Instant>,
}

/// A failed API call, without names or contents.
#[derive(Debug)]
enum StoreError {
    Api(u16, String),
    Unreachable,
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Api(code, reason) => {
                write!(
                    f,
                    "the Kubernetes API refused a Secret request ({code} {reason})"
                )
            }
            StoreError::Unreachable => f.write_str("the Kubernetes API is unreachable"),
        }
    }
}

impl std::error::Error for StoreError {}

impl StoreError {
    fn code(&self) -> Option<u16> {
        match self {
            StoreError::Api(c, _) => Some(*c),
            StoreError::Unreachable => None,
        }
    }
}

/// [`TokenStore`], [`SessionStore`] and [`IdentityStore`] on Secrets.
pub struct KubeSecretStore {
    secrets: Api<Secret>,
    namespace: String,
    instance: String,
    max_logins: u64,
    api_timeout: Duration,
    logins: Mutex<LoginCount>,
    negative: Mutex<NegativeCache>,
}

impl std::fmt::Debug for KubeSecretStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KubeSecretStore")
            .field("namespace", &self.namespace)
            .field("instance", &self.instance)
            .finish_non_exhaustive()
    }
}

fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn token_secret_name(sha256: &str) -> String {
    format!("fs-tok-{sha256}")
}

fn name_claim_secret_name(name: &str) -> String {
    format!("fs-tokname-{}", sha256_hex(name))
}

fn session_secret_name(key: &str) -> String {
    format!("fs-ses-{key}")
}

fn login_secret_name(key: &str) -> String {
    format!("fs-login-{key}")
}

fn identity_secret_name(name: &str) -> String {
    format!("fs-identity-{}", sha256_hex(name))
}

fn encode<T: Serialize>(v: &T) -> anyhow::Result<Vec<u8>> {
    let b = serde_json::to_vec(v)?;
    if b.len() > MAX_RECORD_BYTES {
        anyhow::bail!(
            "the record is {} bytes, more than the store's limit of {MAX_RECORD_BYTES}",
            b.len()
        );
    }
    Ok(b)
}

fn decode<T: for<'de> Deserialize<'de>>(s: &Secret) -> anyhow::Result<T> {
    let raw = s
        .data
        .as_ref()
        .and_then(|d| d.get(RECORD))
        .ok_or_else(|| anyhow::anyhow!("a store Secret has no record"))?;
    serde_json::from_slice(&raw.0)
        .map_err(|_| anyhow::anyhow!("a store Secret has an unreadable record"))
}

fn expires_at(meta: &ObjectMeta) -> Option<DateTime<Utc>> {
    meta.annotations
        .as_ref()?
        .get(EXPIRES_AT)
        .and_then(|v| DateTime::parse_from_rfc3339(v).ok())
        .map(|t| t.with_timezone(&Utc))
}

fn check_key(key: &str) -> anyhow::Result<()> {
    if !is_sha256_hex(key) {
        anyhow::bail!("store keys must be 64 lowercase hexadecimal characters");
    }
    Ok(())
}

fn uid_precondition(meta: &ObjectMeta, with_rv: bool) -> DeleteParams {
    DeleteParams {
        preconditions: Some(Preconditions {
            uid: meta.uid.clone(),
            resource_version: if with_rv {
                meta.resource_version.clone()
            } else {
                None
            },
        }),
        ..Default::default()
    }
}

impl KubeSecretStore {
    /// A store on Secrets of `namespace` (the broker's), separated from other installations by
    /// the `instance` label value.
    pub fn new(client: Client, namespace: &str, instance: &str) -> Self {
        Self {
            secrets: Api::namespaced(client, namespace),
            namespace: namespace.to_string(),
            instance: instance.to_string(),
            max_logins: DEFAULT_MAX_LOGINS,
            api_timeout: Duration::from_secs(10),
            logins: Mutex::new(LoginCount::default()),
            negative: Mutex::new(NegativeCache::new(NEGATIVE_TTL, NEGATIVE_CAPACITY)),
        }
    }

    /// Replaces the per-replica cache of unknown keys ([`NEGATIVE_TTL`] and
    /// [`NEGATIVE_CAPACITY`] by default); a zero `ttl` turns it off.
    pub fn with_negative_cache(mut self, ttl: Duration, capacity: usize) -> Self {
        self.negative = Mutex::new(NegativeCache::new(ttl, capacity));
        self
    }

    fn negative(&self) -> std::sync::MutexGuard<'_, NegativeCache> {
        self.negative.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The Secret `name` of `kind` for the store key `cache_key`, answered from the cache of
    /// unknown keys when it is there; an unknown answer is remembered.
    async fn lookup(
        &self,
        cache_key: String,
        name: &str,
        kind: &str,
    ) -> anyhow::Result<Option<Secret>> {
        let Some(epoch) = self.negative().check(&cache_key, Instant::now()) else {
            return Ok(None);
        };
        let s = self.get_secret(name, kind).await?;
        if s.is_none() {
            self.negative().remember(cache_key, epoch, Instant::now());
        }
        Ok(s)
    }

    /// Bounds pending logins (approximately across replicas: each counts at most every 10 s).
    pub fn with_max_logins(mut self, max: u64) -> Self {
        self.max_logins = max.max(1);
        self
    }

    /// Deletes expired sign-in sessions and pending logins; returns how many. Run it from the
    /// maintenance loop (every 10 minutes).
    pub async fn purge(&self) -> anyhow::Result<u64> {
        self.purge_expired(Utc::now()).await
    }

    async fn call<T>(
        &self,
        verb: &'static str,
        fut: impl std::future::Future<Output = kube::Result<T>>,
    ) -> Result<T, StoreError> {
        let r = match tokio::time::timeout(self.api_timeout, fut).await {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(kube::Error::Api(s))) => Err(StoreError::Api(s.code, s.reason.clone())),
            Ok(Err(e)) => {
                tracing::warn!(verb, error = %e, "Kubernetes API call of the platform store failed");
                Err(StoreError::Unreachable)
            }
            Err(_) => Err(StoreError::Unreachable),
        };
        let result = match &r {
            Ok(_) => "ok",
            Err(StoreError::Api(404, _)) => "not_found",
            Err(StoreError::Api(409, _)) => "conflict",
            Err(StoreError::Api(..)) => "error",
            Err(StoreError::Unreachable) => "unreachable",
        };
        metrics::counter!(faststeer_core::metrics::KUBE_REQUESTS_TOTAL,
            faststeer_core::metrics::label::VERB => verb,
            faststeer_core::metrics::label::RESOURCE => "secrets",
            faststeer_core::metrics::label::RESULT => result)
        .increment(1);
        r
    }

    fn labels(&self, kind: &str) -> BTreeMap<String, String> {
        [
            (labels::MANAGED_BY, labels::MANAGED_BY_VALUE),
            (label::INSTANCE, self.instance.as_str()),
            (label::STORE, kind),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
    }

    fn selector(&self, kind: &str) -> String {
        format!(
            "{}={},{}={kind}",
            label::INSTANCE,
            self.instance,
            label::STORE
        )
    }

    fn secret(
        &self,
        name: String,
        kind: &str,
        extra: &[(&str, String)],
        expires: Option<DateTime<Utc>>,
        record: Vec<u8>,
    ) -> Secret {
        let mut l = self.labels(kind);
        for (k, v) in extra {
            l.insert(k.to_string(), v.clone());
        }
        Secret {
            metadata: ObjectMeta {
                name: Some(name),
                namespace: Some(self.namespace.clone()),
                labels: Some(l),
                annotations: expires.map(|t| [(EXPIRES_AT.to_string(), format_time(t))].into()),
                ..Default::default()
            },
            type_: Some("Opaque".into()),
            data: Some([(RECORD.to_string(), ByteString(record))].into()),
            ..Default::default()
        }
    }

    fn is_ours(&self, s: &Secret, kind: &str) -> bool {
        let l = s.metadata.labels.as_ref();
        let get = |k: &str| l.and_then(|l| l.get(k)).map(String::as_str);
        get(label::INSTANCE) == Some(self.instance.as_str()) && get(label::STORE) == Some(kind)
    }

    async fn get_secret(&self, name: &str, kind: &str) -> anyhow::Result<Option<Secret>> {
        Ok(self
            .call("get", self.secrets.get_opt(name))
            .await?
            .filter(|s| self.is_ours(s, kind)))
    }

    /// Creates a Secret; when one with the name exists, replaces it (same key, newer record).
    async fn put(&self, s: Secret) -> anyhow::Result<()> {
        let name = s.metadata.name.clone().unwrap_or_default();
        match self
            .call("create", self.secrets.create(&PostParams::default(), &s))
            .await
        {
            Ok(_) => return Ok(()),
            Err(e) if e.code() == Some(409) => {}
            Err(e) => return Err(e.into()),
        }
        for _ in 0..CAS_ATTEMPTS {
            let Some(cur) = self.call("get", self.secrets.get_opt(&name)).await? else {
                match self
                    .call("create", self.secrets.create(&PostParams::default(), &s))
                    .await
                {
                    Ok(_) => return Ok(()),
                    Err(e) if e.code() == Some(409) => continue,
                    Err(e) => return Err(e.into()),
                }
            };
            let mut next = s.clone();
            next.metadata.resource_version = cur.metadata.resource_version;
            match self
                .call(
                    "replace",
                    self.secrets.replace(&name, &PostParams::default(), &next),
                )
                .await
            {
                Ok(_) => return Ok(()),
                Err(e) if matches!(e.code(), Some(404 | 409)) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        anyhow::bail!("a store Secret kept changing concurrently")
    }

    async fn replace(&self, s: &Secret) -> Result<Secret, StoreError> {
        let name = s.metadata.name.clone().unwrap_or_default();
        self.call(
            "replace",
            self.secrets.replace(&name, &PostParams::default(), s),
        )
        .await
    }

    async fn delete(&self, meta: &ObjectMeta, with_rv: bool) -> Result<bool, StoreError> {
        let name = meta.name.clone().unwrap_or_default();
        match self
            .call(
                "delete",
                self.secrets.delete(&name, &uid_precondition(meta, with_rv)),
            )
            .await
        {
            Ok(_) => Ok(true),
            Err(e) if matches!(e.code(), Some(404 | 409)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    async fn list(&self, kind: &str, extra: Option<(&str, &str)>) -> anyhow::Result<Vec<Secret>> {
        let mut sel = self.selector(kind);
        if let Some((k, v)) = extra {
            sel.push_str(&format!(",{k}={v}"));
        }
        let lp = ListParams::default().labels(&sel);
        Ok(self.call("list", self.secrets.list(&lp)).await?.items)
    }

    async fn token_secret_by_id(&self, id: Uuid) -> anyhow::Result<Option<Secret>> {
        Ok(self
            .list(KIND_TOKEN, Some((label::TOKEN_ID, &id.to_string())))
            .await?
            .into_iter()
            .next())
    }

    /// Deletes the name claim of `name` if it still names `id`.
    async fn release_name(&self, name: &str, id: Uuid) -> anyhow::Result<()> {
        if let Some(claim) = self
            .get_secret(&name_claim_secret_name(name), KIND_TOKEN_NAME)
            .await?
            && decode::<NameClaim>(&claim).is_ok_and(|c| c.id == id)
        {
            self.delete(&claim.metadata, true).await?;
        }
        Ok(())
    }

    /// Claims `t.name` for `t.id`. `false` when an active token holds it.
    async fn claim_name(&self, t: &ApiToken, now: DateTime<Utc>) -> anyhow::Result<bool> {
        let name = name_claim_secret_name(&t.name);
        let claim = self.secret(
            name.clone(),
            KIND_TOKEN_NAME,
            &[],
            None,
            encode(&NameClaim { id: t.id })?,
        );
        for _ in 0..CAS_ATTEMPTS {
            match self
                .call(
                    "create",
                    self.secrets.create(&PostParams::default(), &claim),
                )
                .await
            {
                Ok(_) => return Ok(true),
                Err(e) if e.code() == Some(409) => {}
                Err(e) => return Err(e.into()),
            }
            let Some(cur) = self.get_secret(&name, KIND_TOKEN_NAME).await? else {
                continue;
            };
            if let Ok(holder) = decode::<NameClaim>(&cur)
                && let Some(s) = self.token_secret_by_id(holder.id).await?
            {
                let mut tok: StoredToken = decode(&s)?;
                if tok.name == t.name && tok.revoked_at.is_none() {
                    if tok.expires_at > now {
                        return Ok(false);
                    }
                    tok.revoked_at = Some(tok.expires_at);
                    let mut next = s.clone();
                    next.data = Some([(RECORD.to_string(), ByteString(encode(&tok)?))].into());
                    match self.replace(&next).await {
                        Ok(_) => {}
                        Err(e) if matches!(e.code(), Some(404 | 409)) => continue,
                        Err(e) => return Err(e.into()),
                    }
                }
            }
            let mut next = claim.clone();
            next.metadata.resource_version = cur.metadata.resource_version.clone();
            match self.replace(&next).await {
                Ok(_) => return Ok(true),
                Err(e) if matches!(e.code(), Some(404 | 409)) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        anyhow::bail!("the token name kept changing concurrently; try again")
    }

    /// Reads, changes and replaces a token record with compare-and-swap. `change` returns
    /// `None` to leave the record as is. Returns the result of `change`, or `None` when the
    /// token does not exist.
    async fn update_token<R>(
        &self,
        id: Uuid,
        mut change: impl FnMut(&mut StoredToken) -> Option<R>,
    ) -> anyhow::Result<Option<R>> {
        for _ in 0..CAS_ATTEMPTS {
            let Some(s) = self.token_secret_by_id(id).await? else {
                return Ok(None);
            };
            let mut tok: StoredToken = decode(&s)?;
            let Some(r) = change(&mut tok) else {
                return Ok(None);
            };
            let mut next = s.clone();
            next.data = Some([(RECORD.to_string(), ByteString(encode(&tok)?))].into());
            match self.replace(&next).await {
                Ok(_) => return Ok(Some(r)),
                Err(e) if matches!(e.code(), Some(404 | 409)) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        anyhow::bail!("the token kept changing concurrently; try again")
    }

    async fn tokens(&self) -> anyhow::Result<Vec<ApiToken>> {
        Ok(self
            .list(KIND_TOKEN, None)
            .await?
            .iter()
            .filter_map(|s| match decode::<StoredToken>(s) {
                Ok(t) => Some(t.into()),
                Err(e) => {
                    tracing::warn!(error = %e, "skipping an unreadable token Secret");
                    None
                }
            })
            .collect())
    }

    async fn count_logins(&self, force: bool) -> anyhow::Result<u64> {
        {
            let c = self.logins.lock().unwrap_or_else(|e| e.into_inner());
            if !force && c.at.is_some_and(|t| t.elapsed() < LOGIN_RECOUNT) {
                return Ok(c.count);
            }
        }
        let lp = ListParams::default().labels(&self.selector(KIND_LOGIN));
        let n = self
            .call("list", self.secrets.list_metadata(&lp))
            .await?
            .items
            .len() as u64;
        let mut c = self.logins.lock().unwrap_or_else(|e| e.into_inner());
        c.count = n;
        c.at = Some(Instant::now());
        Ok(n)
    }

    /// Deletes expired Secrets of one kind; deletes carry the UID and `resourceVersion`, so a
    /// concurrent touch that extends the expiry wins.
    async fn purge_kind(&self, kind: &str, now: DateTime<Utc>) -> anyhow::Result<u64> {
        let lp = ListParams::default().labels(&self.selector(kind));
        let list = self.call("list", self.secrets.list_metadata(&lp)).await?;
        let mut n = 0;
        for item in list.items {
            if expires_at(&item.metadata).is_none_or(|t| t <= now)
                && self.delete(&item.metadata, true).await?
            {
                n += 1;
            }
        }
        Ok(n)
    }
}

#[async_trait]
impl TokenStore for KubeSecretStore {
    async fn create(&self, t: &ApiToken, now: DateTime<Utc>) -> anyhow::Result<bool> {
        if !is_sha256_hex(&t.sha256) {
            anyhow::bail!("token hashes must be 64 lowercase hexadecimal characters");
        }
        let record = encode(&StoredToken::from(t))?;
        if !self.claim_name(t, now).await? {
            return Ok(false);
        }
        let s = self.secret(
            token_secret_name(&t.sha256),
            KIND_TOKEN,
            &[(label::TOKEN_ID, t.id.to_string())],
            None,
            record,
        );
        let ck = format!("{KIND_TOKEN}:{}", t.sha256);
        self.negative().forget(&ck);
        let created = self
            .call("create", self.secrets.create(&PostParams::default(), &s))
            .await;
        self.negative().forget(&ck);
        match created {
            Ok(_) => Ok(true),
            Err(e) => {
                if let Err(r) = self.release_name(&t.name, t.id).await {
                    tracing::warn!(error = %r, "could not release a token name claim");
                }
                if e.code() == Some(409) {
                    anyhow::bail!("duplicate token");
                }
                Err(e.into())
            }
        }
    }

    async fn get(&self, id: Uuid) -> anyhow::Result<Option<ApiToken>> {
        self.token_secret_by_id(id)
            .await?
            .map(|s| decode::<StoredToken>(&s).map(Into::into))
            .transpose()
    }

    async fn by_hash(&self, sha256: &str) -> anyhow::Result<Option<ApiToken>> {
        if !is_sha256_hex(sha256) {
            return Ok(None);
        }
        self.lookup(
            format!("{KIND_TOKEN}:{sha256}"),
            &token_secret_name(sha256),
            KIND_TOKEN,
        )
        .await?
        .map(|s| decode::<StoredToken>(&s).map(Into::into))
        .transpose()
    }

    async fn list(&self) -> anyhow::Result<Vec<ApiToken>> {
        let mut out = self.tokens().await?;
        out.sort_by_key(|t| std::cmp::Reverse((t.created_at, t.id)));
        out.truncate(LIST_MAX);
        Ok(out)
    }

    async fn list_all(&self) -> anyhow::Result<Vec<ApiToken>> {
        self.tokens().await
    }

    async fn delete_ended(&self, id: Uuid, now: DateTime<Utc>) -> anyhow::Result<bool> {
        let Some(s) = self.token_secret_by_id(id).await? else {
            return Ok(false);
        };
        let t = decode::<StoredToken>(&s)?;
        if (!t.revoked && t.expires_at > now) || !self.delete(&s.metadata, true).await? {
            return Ok(false);
        }
        self.release_name(&t.name, t.id).await?;
        Ok(true)
    }

    async fn revoke(&self, id: Uuid, at: DateTime<Utc>) -> anyhow::Result<bool> {
        let name = self
            .update_token(id, |t| {
                if t.revoked_at.is_some() || t.expires_at <= at {
                    return None;
                }
                t.revoked = true;
                t.revoked_at = Some(at);
                Some(t.name.clone())
            })
            .await?;
        match name {
            Some(n) => {
                if let Err(e) = self.release_name(&n, id).await {
                    tracing::warn!(error = %e, "could not release a token name claim");
                }
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn touch(&self, id: Uuid, at: DateTime<Utc>) -> anyhow::Result<()> {
        let r = self
            .update_token(id, |t| {
                t.last_used_at
                    .is_none_or(|l| l <= at - chrono::Duration::minutes(1))
                    .then(|| t.last_used_at = Some(at))
            })
            .await;
        if let Err(e) = r {
            tracing::debug!(error = %e, "token use not recorded");
        }
        Ok(())
    }

    async fn count_active(&self, now: DateTime<Utc>) -> anyhow::Result<i64> {
        Ok(self
            .tokens()
            .await?
            .iter()
            .filter(|t| t.status(now) == TokenStatus::Active)
            .count() as i64)
    }

    async fn purge_inactive_before(&self, at: DateTime<Utc>) -> anyhow::Result<u64> {
        let mut n = 0;
        for s in self.list(KIND_TOKEN, None).await? {
            let Ok(t) = decode::<StoredToken>(&s) else {
                continue;
            };
            if (t.revoked_at.is_some_and(|r| r < at) || t.expires_at < at)
                && self.delete(&s.metadata, false).await?
            {
                n += 1;
                self.release_name(&t.name, t.id).await?;
            }
        }
        Ok(n)
    }
}

#[async_trait]
impl SessionStore for KubeSecretStore {
    async fn create_session(
        &self,
        key: &str,
        record: &SessionRecord,
        expires_at: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        check_key(key)?;
        let ck = format!("{KIND_SESSION}:{key}");
        self.negative().forget(&ck);
        let s = self.secret(
            session_secret_name(key),
            KIND_SESSION,
            &[],
            Some(expires_at),
            encode(record)?,
        );
        let r = self.put(s).await;
        // A read that ran while the Secret was being created may have remembered it as unknown.
        self.negative().forget(&ck);
        r
    }

    async fn session(&self, key: &str) -> anyhow::Result<Option<SessionRecord>> {
        if !is_sha256_hex(key) {
            return Ok(None);
        }
        self.lookup(
            format!("{KIND_SESSION}:{key}"),
            &session_secret_name(key),
            KIND_SESSION,
        )
        .await?
        .map(|s| decode(&s))
        .transpose()
    }

    async fn touch_session(
        &self,
        key: &str,
        last_seen: DateTime<Utc>,
        expires: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        if !is_sha256_hex(key) {
            return Ok(());
        }
        for _ in 0..CAS_ATTEMPTS {
            let Some(s) = self
                .lookup(
                    format!("{KIND_SESSION}:{key}"),
                    &session_secret_name(key),
                    KIND_SESSION,
                )
                .await?
            else {
                return Ok(());
            };
            let mut r: SessionRecord = decode(&s)?;
            let old_exp = expires_at(&s.metadata);
            if r.last_seen >= last_seen && old_exp.is_some_and(|e| e >= expires) {
                return Ok(());
            }
            r.last_seen = r.last_seen.max(last_seen);
            let exp = old_exp.map_or(expires, |e| e.max(expires));
            let mut next = s.clone();
            next.data = Some([(RECORD.to_string(), ByteString(encode(&r)?))].into());
            next.metadata
                .annotations
                .get_or_insert_with(BTreeMap::new)
                .insert(EXPIRES_AT.into(), format_time(exp));
            match self.replace(&next).await {
                Ok(_) => return Ok(()),
                Err(e) if e.code() == Some(404) => return Ok(()),
                Err(e) if e.code() == Some(409) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        anyhow::bail!("the sign-in session kept changing concurrently")
    }

    async fn delete_sessions_of(&self, name: &str) -> anyhow::Result<Option<u64>> {
        let lp = ListParams::default().labels(&self.selector(KIND_SESSION));
        let list = self.call("list", self.secrets.list(&lp)).await?;
        let mut n = 0;
        for s in list.items {
            if decode::<SessionRecord>(&s).is_ok_and(|r| r.name == name)
                && self.delete(&s.metadata, false).await?
            {
                n += 1;
            }
        }
        Ok(Some(n))
    }

    async fn delete_session(&self, key: &str) -> anyhow::Result<Option<SessionRecord>> {
        if !is_sha256_hex(key) {
            return Ok(None);
        }
        for _ in 0..CAS_ATTEMPTS {
            let Some(s) = self
                .lookup(
                    format!("{KIND_SESSION}:{key}"),
                    &session_secret_name(key),
                    KIND_SESSION,
                )
                .await?
            else {
                return Ok(None);
            };
            let r: SessionRecord = decode(&s)?;
            match self
                .call(
                    "delete",
                    self.secrets.delete(
                        s.metadata.name.as_deref().unwrap_or_default(),
                        &uid_precondition(&s.metadata, true),
                    ),
                )
                .await
            {
                Ok(_) => return Ok(Some(r)),
                Err(e) if e.code() == Some(404) => return Ok(None),
                Err(e) if e.code() == Some(409) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        anyhow::bail!("the sign-in session kept changing concurrently")
    }

    async fn put_login(
        &self,
        key: &str,
        login: &PendingLogin,
        expires: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        check_key(key)?;
        if self.count_logins(false).await? >= self.max_logins {
            self.purge_kind(KIND_LOGIN, Utc::now()).await?;
            if self.count_logins(true).await? >= self.max_logins {
                anyhow::bail!("too many pending logins");
            }
        }
        let ck = format!("{KIND_LOGIN}:{key}");
        self.negative().forget(&ck);
        let s = self.secret(
            login_secret_name(key),
            KIND_LOGIN,
            &[],
            Some(expires),
            encode(login)?,
        );
        let r = self.put(s).await;
        self.negative().forget(&ck);
        r?;
        self.logins.lock().unwrap_or_else(|e| e.into_inner()).count += 1;
        Ok(())
    }

    async fn take_login(
        &self,
        key: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Option<PendingLogin>> {
        if !is_sha256_hex(key) {
            return Ok(None);
        }
        let Some(s) = self
            .lookup(
                format!("{KIND_LOGIN}:{key}"),
                &login_secret_name(key),
                KIND_LOGIN,
            )
            .await?
        else {
            return Ok(None);
        };
        let login: PendingLogin = decode(&s)?;
        // The delete is the single-use gate: only one caller's delete with this UID and
        // resourceVersion succeeds.
        if !self.delete(&s.metadata, true).await? {
            return Ok(None);
        }
        Ok(expires_at(&s.metadata)
            .is_some_and(|e| e > now)
            .then_some(login))
    }

    async fn purge_expired(&self, now: DateTime<Utc>) -> anyhow::Result<u64> {
        Ok(self.purge_kind(KIND_SESSION, now).await? + self.purge_kind(KIND_LOGIN, now).await?)
    }
}

#[async_trait]
impl IdentityStore for KubeSecretStore {
    async fn claim_name(
        &self,
        issuer: &str,
        audience: &str,
        name: &str,
        subject: &str,
    ) -> anyhow::Result<String> {
        let secret = identity_secret_name(name);
        for _ in 0..CAS_ATTEMPTS {
            let cur = self.get_secret(&secret, KIND_IDENTITY).await?;
            let mut id: StoredIdentity = match &cur {
                Some(s) => decode(s)?,
                None => StoredIdentity {
                    name: name.to_string(),
                    ..StoredIdentity::default()
                },
            };
            if let Some(s) = id
                .subjects
                .iter()
                .find(|s| s.issuer == issuer && s.audience == audience)
            {
                return Ok(s.subject.clone());
            }
            id.subjects.push(StoredSubject {
                issuer: issuer.to_string(),
                audience: audience.to_string(),
                subject: subject.to_string(),
            });
            let record = encode(&id)?;
            let written = match cur {
                Some(mut s) => {
                    s.data = Some([(RECORD.to_string(), ByteString(record))].into());
                    self.replace(&s).await
                }
                None => {
                    let s = self.secret(secret.clone(), KIND_IDENTITY, &[], None, record);
                    self.call("create", self.secrets.create(&PostParams::default(), &s))
                        .await
                }
            };
            match written {
                Ok(_) => return Ok(subject.to_string()),
                Err(e) if matches!(e.code(), Some(404 | 409)) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        anyhow::bail!("the record of a user name kept changing concurrently")
    }

    async fn release_name(&self, name: &str) -> anyhow::Result<u64> {
        let Some(s) = self
            .get_secret(&identity_secret_name(name), KIND_IDENTITY)
            .await?
        else {
            return Ok(0);
        };
        let n = decode::<StoredIdentity>(&s).map_or(1, |i| i.subjects.len() as u64);
        Ok(if self.delete(&s.metadata, false).await? {
            n
        } else {
            0
        })
    }
}

#[cfg(test)]
mod tests;

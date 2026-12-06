//! An in-memory [`SessionBackend`] for tests that run without a cluster (feature `testing`).
//!
//! Deterministic: pod IPs are taken from 198.51.100.0/24 in creation order, the clock can be
//! fixed, and failures happen only when a knob asks for them. Readiness waits use `tokio::time`,
//! so tests with a paused clock run instantly.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tokio::sync::broadcast;

use crate::backend::{
    BackendError, BackendStatus, CreateOutcome, EgressStatus, RECENTLY_ENDED_CAPACITY,
    SessionBackend, StartFailure,
};
use crate::ids::{ClientRef, SessionId, TeamName, is_sha256_hex};
use crate::model::{
    EndReason, Owner, SessionEvent, SessionFilter, SessionRecord, SessionSpec, SessionSpecView,
    SessionState, TeamUsage,
};

/// Knobs of a [`FakeBackend`].
#[derive(Clone, Debug)]
pub struct FakeKnobs {
    /// Slots per team; teams not listed get `default_slots`.
    pub slots: BTreeMap<TeamName, u32>,
    /// Slots of teams not in `slots`.
    pub default_slots: u32,
    /// How long `wait_ready` takes before the session is Ready.
    pub ready_delay: Duration,
    /// When set, `create` answers `NoCapacity` with this message.
    pub no_capacity: Option<String>,
    /// Start failures handed out by the next `wait_ready` calls, in order.
    pub start_failures: VecDeque<StartFailure>,
    /// When set, every async call fails with `Unavailable` and this message.
    pub unavailable: Option<String>,
    /// Name of this replica in `attachments`.
    pub replica: String,
    /// Fixed clock; `None` uses the system clock.
    pub now: Option<DateTime<Utc>>,
}

impl Default for FakeKnobs {
    fn default() -> Self {
        Self {
            slots: BTreeMap::new(),
            default_slots: 10,
            ready_delay: Duration::ZERO,
            no_capacity: None,
            start_failures: VecDeque::new(),
            unavailable: None,
            replica: "faststeer-0".into(),
            now: None,
        }
    }
}

struct State {
    knobs: FakeKnobs,
    live: BTreeMap<SessionId, Arc<SessionRecord>>,
    ended: VecDeque<Arc<SessionRecord>>,
    status: BackendStatus,
    team_egress: BTreeMap<TeamName, EgressStatus>,
    created: u32,
    ended_by: BTreeMap<SessionId, Option<Owner>>,
}

/// In-memory backend. Every created session gets a fake pod; `end` removes it at once
/// (`ending` and `ended` events are both sent).
pub struct FakeBackend {
    state: Mutex<State>,
    events: broadcast::Sender<SessionEvent>,
}

impl Default for FakeBackend {
    fn default() -> Self {
        Self::new(FakeKnobs::default())
    }
}

impl FakeBackend {
    /// A backend with these knobs, a synced cache and egress enforced.
    pub fn new(knobs: FakeKnobs) -> Self {
        let now = knobs.now.unwrap_or_else(Utc::now);
        let (events, _) = broadcast::channel(1024);
        Self {
            state: Mutex::new(State {
                knobs,
                live: BTreeMap::new(),
                ended: VecDeque::new(),
                status: BackendStatus {
                    cache_synced: true,
                    last_api_contact: Some(now),
                    egress: EgressStatus::Enforced { checked_at: now },
                    prepull: Vec::new(),
                    warm: Vec::new(),
                },
                team_egress: BTreeMap::new(),
                created: 0,
                ended_by: BTreeMap::new(),
            }),
            events,
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Changes the knobs.
    pub fn with_knobs(&self, f: impl FnOnce(&mut FakeKnobs)) {
        f(&mut self.lock().knobs);
    }

    /// Replaces the reported status. Teams without their own egress status
    /// ([`Self::set_team_egress`]) run under its `egress`.
    pub fn set_status(&self, status: BackendStatus) {
        self.lock().status = status;
    }

    /// Sets the egress status of one team ([`SessionBackend::egress_for_team`]), as a per-team
    /// probe would.
    pub fn set_team_egress(&self, team: &TeamName, egress: EgressStatus) {
        self.lock().team_egress.insert(team.clone(), egress);
    }

    /// Ends a session as the cluster would (crash, OOM, eviction, node loss).
    pub fn kill(&self, id: &SessionId, reason: EndReason, message: &str) {
        let mut st = self.lock();
        Self::finish(
            &mut st,
            &self.events,
            id,
            reason,
            Some(message.to_string()),
            None,
        );
    }

    /// Who ended a session through [`SessionBackend::end`], if anyone did.
    pub fn ended_by(&self, id: &SessionId) -> Option<Option<Owner>> {
        self.lock().ended_by.get(id).cloned()
    }

    /// Number of sessions created so far.
    pub fn created_count(&self) -> u32 {
        self.lock().created
    }

    fn now(st: &State) -> DateTime<Utc> {
        st.knobs.now.unwrap_or_else(Utc::now)
    }

    fn check_up(st: &State) -> Result<(), BackendError> {
        match &st.knobs.unavailable {
            Some(m) => Err(BackendError::Unavailable(m.clone())),
            None => Ok(()),
        }
    }

    fn update(
        st: &mut State,
        events: &broadcast::Sender<SessionEvent>,
        id: &SessionId,
        f: impl FnOnce(&mut SessionRecord),
    ) -> Result<Arc<SessionRecord>, BackendError> {
        let rec = st.live.get(id).ok_or(BackendError::NotFound)?;
        let mut r = (**rec).clone();
        f(&mut r);
        let r = Arc::new(r);
        st.live.insert(id.clone(), r.clone());
        let _ = events.send(SessionEvent::Upserted(r.clone()));
        Ok(r)
    }

    fn finish(
        st: &mut State,
        events: &broadcast::Sender<SessionEvent>,
        id: &SessionId,
        reason: EndReason,
        message: Option<String>,
        by: Option<Option<Owner>>,
    ) -> Option<Arc<SessionRecord>> {
        let rec = st.live.remove(id)?;
        let now = Self::now(st);
        let mut ending = (*rec).clone();
        ending.state = SessionState::Ending;
        ending.end_reason = Some(reason);
        ending.end_message = message.map(|m| crate::labels::encode_end_message(&m));
        let _ = events.send(SessionEvent::Upserted(Arc::new(ending.clone())));
        let mut ended = ending;
        ended.state = SessionState::Ended;
        ended.ended_at = Some(now);
        ended.attachments.clear();
        let ended = Arc::new(ended);
        if st.ended.len() == RECENTLY_ENDED_CAPACITY {
            st.ended.pop_front();
        }
        st.ended.push_back(ended.clone());
        if let Some(by) = by {
            st.ended_by.insert(id.clone(), by);
        }
        let _ = events.send(SessionEvent::Ended(ended.clone()));
        Some(ended)
    }

    fn slots(st: &State, team: &TeamName) -> u32 {
        st.knobs
            .slots
            .get(team)
            .copied()
            .unwrap_or(st.knobs.default_slots)
    }
}

#[async_trait]
impl SessionBackend for FakeBackend {
    async fn create(&self, spec: &SessionSpec) -> Result<CreateOutcome, BackendError> {
        let mut st = self.lock();
        Self::check_up(&st)?;
        if st.live.contains_key(&spec.id) {
            return Err(BackendError::Conflict);
        }
        let used = st
            .live
            .values()
            .filter(|r| r.spec.team == spec.team && r.state.holds_slot())
            .count() as u32;
        if used >= Self::slots(&st, &spec.team) {
            return Ok(CreateOutcome::NoSlot);
        }
        if let Some(m) = &st.knobs.no_capacity {
            return Ok(CreateOutcome::NoCapacity { message: m.clone() });
        }
        st.created += 1;
        let n = st.created;
        let now = Self::now(&st);
        let rec = SessionRecord {
            spec: SessionSpecView::from(spec),
            token_sha256: spec.token_sha256.clone(),
            state: SessionState::Starting,
            pod_name: spec.id.pod_name(),
            pod_uid: format!("00000000-0000-4000-8000-{n:012}"),
            pod_ip: None,
            node: None,
            created_at: now,
            ready_at: None,
            ended_at: None,
            attachments: BTreeMap::new(),
            idle_since: Some(now),
            end_reason: None,
            end_message: None,
            warm: false,
        };
        st.live.insert(spec.id.clone(), Arc::new(rec.clone()));
        let _ = self
            .events
            .send(SessionEvent::Upserted(Arc::new(rec.clone())));
        Ok(CreateOutcome::Created(rec))
    }

    async fn wait_ready(
        &self,
        id: &SessionId,
        timeout: Duration,
    ) -> Result<SessionRecord, StartFailure> {
        let (delay, failure) = {
            let mut st = self.lock();
            if !st.live.contains_key(id) {
                return Err(StartFailure {
                    reason: EndReason::Unknown,
                    message: "the session no longer exists".into(),
                });
            }
            (st.knobs.ready_delay, st.knobs.start_failures.pop_front())
        };
        if let Some(f) = failure {
            let mut st = self.lock();
            Self::finish(
                &mut st,
                &self.events,
                id,
                f.reason,
                Some(f.message.clone()),
                None,
            );
            return Err(f);
        }
        if delay > timeout {
            tokio::time::sleep(timeout).await;
            let f = StartFailure {
                reason: EndReason::StartupTimeout,
                message: format!("the pod was not ready within {} seconds", timeout.as_secs()),
            };
            let mut st = self.lock();
            Self::finish(
                &mut st,
                &self.events,
                id,
                f.reason,
                Some(f.message.clone()),
                None,
            );
            return Err(f);
        }
        tokio::time::sleep(delay).await;
        let mut st = self.lock();
        let now = Self::now(&st);
        let r = Self::update(&mut st, &self.events, id, |r| {
            if r.state == SessionState::Starting {
                let seed = r
                    .pod_uid
                    .rsplit('-')
                    .next()
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                r.state = SessionState::Ready;
                r.ready_at = Some(now);
                r.pod_ip = Some(IpAddr::V4(Ipv4Addr::new(
                    198,
                    51,
                    100,
                    (seed % 250 + 1) as u8,
                )));
                r.node = Some(format!("node-{}", seed % 3));
            }
        })
        .map_err(|_| StartFailure {
            reason: EndReason::Unknown,
            message: "the session ended while starting".into(),
        })?;
        if r.state == SessionState::Ready {
            Ok((*r).clone())
        } else {
            Err(StartFailure {
                reason: r.end_reason.unwrap_or(EndReason::Unknown),
                message: "the session ended while starting".into(),
            })
        }
    }

    async fn end(
        &self,
        id: &SessionId,
        reason: EndReason,
        by: Option<&Owner>,
    ) -> Result<(), BackendError> {
        let mut st = self.lock();
        Self::check_up(&st)?;
        if Self::finish(&mut st, &self.events, id, reason, None, Some(by.cloned())).is_some() {
            return Ok(());
        }
        if st.ended.iter().any(|r| &r.spec.id == id) {
            Ok(())
        } else {
            Err(BackendError::NotFound)
        }
    }

    async fn attach(&self, id: &SessionId) -> Result<(), BackendError> {
        let mut st = self.lock();
        Self::check_up(&st)?;
        match st.live.get(id) {
            None => return Err(BackendError::NotFound),
            Some(r) if r.state != SessionState::Ready => return Err(BackendError::Conflict),
            _ => {}
        }
        let replica = st.knobs.replica.clone();
        Self::update(&mut st, &self.events, id, |r| {
            *r.attachments.entry(replica).or_insert(0) += 1;
            r.idle_since = None;
        })?;
        Ok(())
    }

    async fn detach(&self, id: &SessionId) -> Result<(), BackendError> {
        let mut st = self.lock();
        Self::check_up(&st)?;
        let replica = st.knobs.replica.clone();
        let now = Self::now(&st);
        Self::update(&mut st, &self.events, id, |r| {
            if let Some(n) = r.attachments.get_mut(&replica) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    r.attachments.remove(&replica);
                }
            }
            if r.attached() == 0 && r.idle_since.is_none() {
                r.idle_since = Some(now);
            }
        })?;
        Ok(())
    }

    async fn set_token_hash(&self, id: &SessionId, sha256_hex: &str) -> Result<(), BackendError> {
        if !is_sha256_hex(sha256_hex) {
            return Err(BackendError::Invalid(
                "the token hash must be 64 lowercase hexadecimal characters".into(),
            ));
        }
        let mut st = self.lock();
        Self::check_up(&st)?;
        Self::update(&mut st, &self.events, id, |r| {
            r.token_sha256 = Some(sha256_hex.to_string());
        })?;
        Ok(())
    }

    fn get(&self, id: &SessionId) -> Option<Arc<SessionRecord>> {
        self.lock().live.get(id).cloned()
    }

    fn find_by_ref(&self, teams: &[TeamName], r: &ClientRef) -> Option<Arc<SessionRecord>> {
        let st = self.lock();
        let hit = |rec: &&Arc<SessionRecord>| {
            teams.contains(&rec.spec.team) && rec.spec.client_ref.as_ref() == Some(r)
        };
        let newest = |v: Vec<&Arc<SessionRecord>>| {
            v.into_iter()
                .max_by(|a, b| {
                    a.created_at
                        .cmp(&b.created_at)
                        .then_with(|| b.spec.id.cmp(&a.spec.id))
                })
                .cloned()
        };
        newest(st.live.values().filter(hit).collect())
            .or_else(|| newest(st.ended.iter().filter(hit).collect()))
    }

    fn list(&self, filter: &SessionFilter) -> Vec<Arc<SessionRecord>> {
        filter.apply(self.lock().live.values().cloned().collect::<Vec<_>>())
    }

    fn recently_ended(&self, filter: &SessionFilter) -> Vec<Arc<SessionRecord>> {
        filter.apply(self.lock().ended.iter().cloned().collect::<Vec<_>>())
    }

    fn usage(&self, team: &TeamName) -> TeamUsage {
        let st = self.lock();
        let of_team = || st.live.values().filter(|r| &r.spec.team == team);
        TeamUsage {
            team: team.clone(),
            active: of_team()
                .filter(|r| matches!(r.state, SessionState::Ready | SessionState::Ending))
                .count() as u32,
            starting: of_team()
                .filter(|r| r.state == SessionState::Starting)
                .count() as u32,
            limit: Self::slots(&st, team),
        }
    }

    fn subscribe(&self) -> broadcast::Receiver<SessionEvent> {
        self.events.subscribe()
    }

    fn status(&self) -> BackendStatus {
        self.lock().status.clone()
    }

    fn egress_for_team(&self, team: &TeamName) -> EgressStatus {
        let st = self.lock();
        st.team_egress
            .get(team)
            .cloned()
            .unwrap_or_else(|| st.status.egress.clone())
    }
}

/// Builders for test data.
pub mod fixtures {
    use super::*;
    use crate::ids::{ReplicaId, SessionToken};
    use crate::model::{BrowserName, ResolvedImage, Resources, SessionKind, Ttl};

    /// A CDP session spec of `team` owned by `owner`, with a fresh id and token hash.
    pub fn cdp_spec(team: &str, owner: &str) -> SessionSpec {
        SessionSpec {
            id: SessionId::generate(),
            kind: SessionKind::Cdp,
            browser: BrowserName::Chromium,
            team: TeamName::parse(team).expect("valid team name"),
            owner: Owner {
                name: owner.into(),
                kind: "user".into(),
                subject: None,
            },
            image: ResolvedImage {
                key: crate::playwright::CDP_IMAGE_KEY.into(),
                image: "docker.io/chromedp/headless-shell:159.0.8154.59".into(),
                server_image: None,
                version: "159".into(),
                run_as_user: 65534,
                port: crate::model::CDP_PORT,
                cdp_port: Some(crate::model::CDP_PORT),
                resources: Resources::default(),
                channels: Vec::new(),
            },
            ttl: Ttl {
                idle: Duration::from_secs(300),
                max: Duration::from_secs(3600),
            },
            token_sha256: Some(SessionToken::generate().sha256_hex()),
            client_ref: None,
            user_labels: BTreeMap::new(),
            traceparent: None,
            client: None,
            holder: ReplicaId {
                pod_name: "faststeer-0".into(),
                pod_uid: "00000000-0000-4000-8000-000000000000".into(),
            },
            implicit: false,
        }
    }

    /// An implicit Playwright session spec (Chromium, 1.65).
    pub fn playwright_spec(team: &str, owner: &str) -> SessionSpec {
        let mut s = cdp_spec(team, owner);
        s.kind = SessionKind::Playwright;
        s.image.key = "playwright-1.65".into();
        s.image.image = "mcr.microsoft.com/playwright:v1.65.1-noble".into();
        s.image.version = "1.65".into();
        s.image.port = crate::model::PLAYWRIGHT_PORT;
        s.image.cdp_port = None;
        s.image.run_as_user = 1001;
        s.token_sha256 = None;
        s.implicit = true;
        s
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn lifecycle() {
        let b = FakeBackend::default();
        let mut events = b.subscribe();
        let spec = cdp_spec("web", "alice@example.com");
        let CreateOutcome::Created(rec) = b.create(&spec).await.unwrap() else {
            panic!("not created");
        };
        assert_eq!(rec.state, SessionState::Starting);
        assert_eq!(rec.pod_name, spec.id.pod_name());
        assert!(rec.upstream().is_none());
        assert_eq!(b.attach(&spec.id).await, Err(BackendError::Conflict));
        let ready = b
            .wait_ready(&spec.id, Duration::from_secs(60))
            .await
            .unwrap();
        assert_eq!(ready.state, SessionState::Ready);
        let up = ready.upstream().unwrap();
        assert_eq!(up.addr.port(), 6000);
        assert!(up.addr.to_string().starts_with("198.51.100."));
        b.attach(&spec.id).await.unwrap();
        b.attach(&spec.id).await.unwrap();
        let r = b.get(&spec.id).unwrap();
        assert_eq!(r.attached(), 2);
        assert_eq!(r.idle_since, None);
        b.detach(&spec.id).await.unwrap();
        b.detach(&spec.id).await.unwrap();
        let r = b.get(&spec.id).unwrap();
        assert_eq!(r.attached(), 0);
        assert!(r.idle_since.is_some());
        let new_hash = crate::ids::SessionToken::generate().sha256_hex();
        b.set_token_hash(&spec.id, &new_hash).await.unwrap();
        assert_eq!(
            b.get(&spec.id).unwrap().token_sha256.as_deref(),
            Some(new_hash.as_str())
        );
        assert!(matches!(
            b.set_token_hash(&spec.id, "nope").await,
            Err(BackendError::Invalid(_))
        ));
        let owner = spec.owner.clone();
        b.end(&spec.id, EndReason::EndedByUser, Some(&owner))
            .await
            .unwrap();
        b.end(&spec.id, EndReason::EndedByUser, Some(&owner))
            .await
            .unwrap();
        assert!(b.get(&spec.id).is_none());
        assert_eq!(b.ended_by(&spec.id), Some(Some(owner)));
        let ended = b.recently_ended(&SessionFilter::default());
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].state, SessionState::Ended);
        assert_eq!(ended[0].end_reason, Some(EndReason::EndedByUser));
        assert_eq!(
            b.end(&SessionId::generate(), EndReason::EndedByUser, None)
                .await,
            Err(BackendError::NotFound)
        );

        let mut states = Vec::new();
        while let Ok(ev) = events.try_recv() {
            states.push(ev.record().state);
        }
        assert_eq!(states.first(), Some(&SessionState::Starting));
        assert_eq!(states.last(), Some(&SessionState::Ended));
        for w in states.windows(2) {
            assert!(
                w[0] == w[1] || w[0].can_transition_to(w[1]),
                "{:?} -> {:?}",
                w[0],
                w[1]
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn slots_and_capacity() {
        let b = FakeBackend::default();
        b.with_knobs(|k| {
            k.slots.insert(TeamName::parse("web").unwrap(), 2);
        });
        let a = cdp_spec("web", "a@example.com");
        let c = cdp_spec("web", "a@example.com");
        assert!(matches!(
            b.create(&a).await.unwrap(),
            CreateOutcome::Created(_)
        ));
        assert!(matches!(
            b.create(&c).await.unwrap(),
            CreateOutcome::Created(_)
        ));
        assert_eq!(b.create(&a).await, Err(BackendError::Conflict));
        assert_eq!(
            b.create(&cdp_spec("web", "x@example.com")).await.unwrap(),
            CreateOutcome::NoSlot
        );
        let u = b.usage(&TeamName::parse("web").unwrap());
        assert_eq!((u.active, u.starting, u.limit), (0, 2, 2));
        b.end(&a.id, EndReason::ClientClosed, None).await.unwrap();
        b.with_knobs(|k| k.no_capacity = Some("exceeded quota: pods=10".into()));
        assert_eq!(
            b.create(&cdp_spec("web", "x@example.com")).await.unwrap(),
            CreateOutcome::NoCapacity {
                message: "exceeded quota: pods=10".into()
            }
        );
        b.with_knobs(|k| {
            k.no_capacity = None;
            k.unavailable = Some("cache not synced".into());
        });
        assert_eq!(
            b.create(&cdp_spec("qa", "x@example.com")).await,
            Err(BackendError::Unavailable("cache not synced".into()))
        );
        assert_eq!(b.created_count(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn start_failures_and_timeouts() {
        let b = FakeBackend::default();
        let s = cdp_spec("web", "a@example.com");
        b.create(&s).await.unwrap();
        b.with_knobs(|k| {
            k.start_failures.push_back(StartFailure {
                reason: EndReason::ImagePull,
                message: "Back-off pulling image".into(),
            })
        });
        let e = b
            .wait_ready(&s.id, Duration::from_secs(60))
            .await
            .unwrap_err();
        assert_eq!(e.reason, EndReason::ImagePull);
        assert!(b.get(&s.id).is_none());
        assert_eq!(b.usage(&s.team).starting, 0);

        let s2 = cdp_spec("web", "a@example.com");
        b.create(&s2).await.unwrap();
        b.with_knobs(|k| k.ready_delay = Duration::from_secs(90));
        let start = tokio::time::Instant::now();
        let e = b
            .wait_ready(&s2.id, Duration::from_secs(60))
            .await
            .unwrap_err();
        assert_eq!(e.reason, EndReason::StartupTimeout);
        assert_eq!(start.elapsed(), Duration::from_secs(60));
        let ended = b.recently_ended(&SessionFilter::default());
        assert_eq!(ended.len(), 2);

        let s3 = playwright_spec("web", "a@example.com");
        b.create(&s3).await.unwrap();
        b.with_knobs(|k| k.ready_delay = Duration::from_secs(2));
        let r = b.wait_ready(&s3.id, Duration::from_secs(60)).await.unwrap();
        assert_eq!(r.upstream().unwrap().addr.port(), 3000);
        b.kill(&s3.id, EndReason::OomKilled, "OOMKilled");
        let e = b.recently_ended(&SessionFilter::default());
        assert_eq!(e[0].end_reason, Some(EndReason::OomKilled));
        assert_eq!(e[0].end_message.as_deref(), Some("OOMKilled"));
    }

    #[tokio::test(start_paused = true)]
    async fn listing_and_refs() {
        let t0 = DateTime::parse_from_rfc3339("2026-12-04T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let b = FakeBackend::new(FakeKnobs {
            now: Some(t0),
            ..FakeKnobs::default()
        });
        let r = ClientRef::parse("ci-1").unwrap();
        let mut ids = Vec::new();
        for i in 0..5 {
            b.with_knobs(|k| k.now = Some(t0 + chrono::Duration::seconds(i)));
            let mut s = cdp_spec(if i % 2 == 0 { "web" } else { "qa" }, "a@example.com");
            s.client_ref = Some(r.clone());
            b.create(&s).await.unwrap();
            ids.push(s.id);
        }
        let all = b.list(&SessionFilter {
            limit: 2,
            ..SessionFilter::default()
        });
        assert_eq!(
            all.iter().map(|r| r.spec.id.clone()).collect::<Vec<_>>(),
            vec![ids[4].clone(), ids[3].clone()]
        );
        let f = SessionFilter {
            limit: 2,
            ..SessionFilter::default()
        };
        let next = f.next_cursor(&all).unwrap();
        let page2 = b.list(&SessionFilter {
            limit: 2,
            after: Some(next),
            ..SessionFilter::default()
        });
        assert_eq!(page2[0].spec.id, ids[2]);
        let web = vec![TeamName::parse("web").unwrap()];
        let only_web = b.list(&SessionFilter {
            teams: Some(web.clone()),
            ..SessionFilter::default()
        });
        assert_eq!(only_web.len(), 3);
        assert_eq!(b.find_by_ref(&web, &r).unwrap().spec.id, ids[4]);
        b.end(&ids[4], EndReason::ClientClosed, None).await.unwrap();
        b.end(&ids[2], EndReason::ClientClosed, None).await.unwrap();
        b.end(&ids[0], EndReason::ClientClosed, None).await.unwrap();
        assert_eq!(b.find_by_ref(&web, &r).unwrap().spec.id, ids[4]);
        assert!(
            b.find_by_ref(&web, &ClientRef::parse("other").unwrap())
                .is_none()
        );
        let gone = b.list(&SessionFilter {
            after: Some(SessionId::generate()),
            ..SessionFilter::default()
        });
        assert!(gone.is_empty());
        let starting = b.list(&SessionFilter {
            state: Some(SessionState::Starting),
            owner: Some("a@example.com".into()),
            ..SessionFilter::default()
        });
        assert_eq!(starting.len(), 2);
        assert!(b.status().ready_at(t0));
    }
}

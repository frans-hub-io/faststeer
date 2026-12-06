//! The watch cache: live session pods, the ring of recently ended sessions and the slot Leases
//! of this installation. Fed by watch events; every change that a client can observe becomes a
//! [`SessionEvent`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use faststeer_core::backend::RECENTLY_ENDED_CAPACITY;
use faststeer_core::labels::label;
use faststeer_core::{EndReason, SessionEvent, SessionId, SessionRecord, SessionState, TeamName};
use k8s_openapi::api::coordination::v1::Lease;
use k8s_openapi::api::core::v1::Pod;
use kube::runtime::watcher::Event;
use sha2::{Digest, Sha256};

use crate::record::{pod_failure, to_chrono, try_record_from_pod};
use crate::seal::{SealKey, verify_pod};
use crate::warm::{accept_warm, is_unclaimed};

/// One live session pod.
#[derive(Clone, Debug)]
pub(crate) struct Entry {
    pub record: Arc<SessionRecord>,
    pub pod: Arc<Pod>,
    /// Known only from this replica's create call; the watch has not delivered it yet.
    pub local: bool,
}

/// One slot Lease.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Slot {
    pub team: TeamName,
    pub n: u32,
    pub holder: Option<String>,
    pub uid: String,
    pub created: Option<DateTime<Utc>>,
}

#[derive(Default)]
pub(crate) struct Cache {
    /// `sessions.instance`: slot Lease names carry its hash (K-10).
    pub instance: String,
    /// When set, only pods with a valid seal are sessions (K-04).
    pub seal: Option<SealKey>,
    pub live: BTreeMap<SessionId, Entry>,
    /// Live sessions whose pod this cache saw Ready at least once (any watch event, relist,
    /// own write or create answer), so a session that is Ready and fails between two reaper
    /// passes still counts as started.
    pub ever_ready: BTreeSet<SessionId>,
    /// Unclaimed warm pods of this installation by name (accepted by [`accept_warm`]).
    pub warm: BTreeMap<String, Arc<Pod>>,
    warm_init: Option<BTreeMap<String, Arc<Pod>>>,
    pub ended: VecDeque<Arc<SessionRecord>>,
    pub pods_synced: bool,
    pods_init: Option<BTreeMap<SessionId, Entry>>,
    pub pods_watch_ok: bool,
    pub slots: BTreeMap<String, Slot>,
    slots_init: Option<BTreeMap<String, Slot>>,
    pub slots_synced: bool,
    pub slots_watch_ok: bool,
    pub last_api_contact: Option<DateTime<Utc>>,
}

/// What a pod event changed.
#[derive(Debug, Default)]
pub(crate) struct PodChange {
    pub events: Vec<SessionEvent>,
    /// Sessions whose pods are gone; their slots should be released if still held.
    pub gone: Vec<SessionId>,
    /// The set of warm pods (or one of them) changed.
    pub warm_changed: bool,
}

impl Cache {
    /// An empty cache of the installation `instance`; with `seal`, only sealed pods count.
    pub fn new(instance: String, seal: Option<SealKey>) -> Self {
        Self {
            instance,
            seal,
            ..Default::default()
        }
    }

    pub fn synced(&self) -> bool {
        self.pods_synced && self.slots_synced && self.pods_watch_ok && self.slots_watch_ok
    }

    /// Whether `id` ended here with another pod: this installation never reuses a session id,
    /// so a new pod with the id of an ended session is not a session (K-04).
    fn ended_id(&self, id: &SessionId, uid: &str) -> bool {
        self.ended
            .iter()
            .rev()
            .any(|r| &r.spec.id == id && r.pod_uid != uid)
    }

    /// The pod as an unclaimed warm pod of this installation, if it is one.
    fn warm_from(&self, pod: &Pod) -> Option<Arc<Pod>> {
        if !is_unclaimed(pod) {
            return None;
        }
        match accept_warm(pod, &self.instance, self.seal.as_ref()) {
            Ok(()) => Some(Arc::new(pod.clone())),
            Err(e) => {
                tracing::warn!(
                    pod = pod.metadata.name.as_deref().unwrap_or_default(),
                    error = %e,
                    "ignoring a pod with warm pod labels that this installation did not create"
                );
                None
            }
        }
    }

    /// Removes a warm pod by name (any UID when `uid` is `None`). Whether it was there.
    fn drop_warm(&mut self, name: &str, uid: Option<&str>) -> bool {
        let hit = self
            .warm
            .get(name)
            .is_some_and(|p| uid.is_none() || p.metadata.uid.as_deref() == uid);
        if hit {
            self.warm.remove(name);
        }
        hit
    }

    fn entry_from(&self, pod: Pod) -> Option<(SessionId, Entry)> {
        if let Some(key) = &self.seal
            && pod
                .metadata
                .labels
                .as_ref()
                .is_some_and(|l| l.contains_key(label::SESSION_ID))
            && let Err(e) = verify_pod(key, &pod)
        {
            tracing::warn!(
                pod = pod.metadata.name.as_deref().unwrap_or_default(),
                error = %e,
                "ignoring a pod with session labels that this installation did not create"
            );
            return None;
        }
        match try_record_from_pod(&pod) {
            Ok(r) => Some((
                r.spec.id.clone(),
                Entry {
                    record: Arc::new(r),
                    pod: Arc::new(pod),
                    local: false,
                },
            )),
            Err(e) => {
                if pod
                    .metadata
                    .labels
                    .as_ref()
                    .is_some_and(|l| l.contains_key(label::SESSION_ID))
                {
                    tracing::warn!(
                        pod = pod.metadata.name.as_deref().unwrap_or_default(),
                        error = %e,
                        "ignoring a session pod with unreadable metadata"
                    );
                }
                None
            }
        }
    }

    /// Applies one pod watch event.
    pub fn apply_pod_event(&mut self, ev: Event<Pod>, now: DateTime<Utc>) -> PodChange {
        let mut ch = PodChange::default();
        match ev {
            Event::Init => {
                self.pods_init = Some(BTreeMap::new());
                self.warm_init = Some(BTreeMap::new());
            }
            Event::InitApply(pod) => {
                if let Some(w) = self.warm_from(&pod) {
                    if let (Some(buf), Some(name)) =
                        (self.warm_init.as_mut(), pod.metadata.name.clone())
                    {
                        buf.insert(name, w);
                    }
                } else if let Some((id, e)) = self.entry_from(pod) {
                    let previous = self.live.get(&id).map(|o| o.record.pod_uid.clone());
                    if let Some(buf) = self.pods_init.as_mut() {
                        match buf.get(&id) {
                            Some(have) if prefer_first(have, &e, previous.as_deref()) => {
                                warn_shadow(&id, &e);
                            }
                            Some(have) => {
                                warn_shadow(&id, have);
                                buf.insert(id, e);
                            }
                            None => {
                                buf.insert(id, e);
                            }
                        }
                    }
                }
            }
            Event::InitDone => {
                self.warm = self.warm_init.take().unwrap_or_default();
                ch.warm_changed = true;
                let mut next = self.pods_init.take().unwrap_or_default();
                let old = std::mem::take(&mut self.live);
                for (id, n) in &next {
                    if old.get(id).is_none_or(|o| o.record != n.record) {
                        ch.events.push(SessionEvent::Upserted(n.record.clone()));
                    }
                }
                for (id, e) in old {
                    if next.contains_key(&id) {
                        continue;
                    }
                    if e.local {
                        next.insert(id, e);
                    } else {
                        ch.gone.push(id);
                        ch.events
                            .push(SessionEvent::Ended(self.push_ended(&e, now)));
                    }
                }
                self.live = next;
                let live = &self.live;
                self.ever_ready.retain(|id| live.contains_key(id));
                for (id, e) in &self.live {
                    if e.record.state == SessionState::Ready {
                        self.ever_ready.insert(id.clone());
                    }
                }
                self.pods_synced = true;
            }
            Event::Apply(pod) => {
                if let Some(w) = self.warm_from(&pod) {
                    if let Some(name) = pod.metadata.name.clone() {
                        self.warm.insert(name, w);
                        ch.warm_changed = true;
                    }
                    self.pods_watch_ok = true;
                    return ch;
                }
                if let Some(name) = pod.metadata.name.as_deref()
                    && self.drop_warm(name, None)
                {
                    ch.warm_changed = true;
                }
                if let Some((id, e)) = self.entry_from(pod)
                    && !self.ended_uid(&e.record.pod_uid)
                    && !self.ended_id(&id, &e.record.pod_uid)
                {
                    // K-04: the first pod seen for an id stays the session; a later pod with
                    // the same id (another UID) is someone else's.
                    if let Some(have) = self.live.get(&id)
                        && have.record.pod_uid != e.record.pod_uid
                        && !have.record.pod_uid.is_empty()
                    {
                        warn_shadow(&id, &e);
                        self.pods_watch_ok = true;
                        return ch;
                    }
                    let changed = self.live.get(&id).is_none_or(|o| o.record != e.record);
                    let rec = e.record.clone();
                    self.note_ready(&rec);
                    self.live.insert(id, e);
                    if changed {
                        ch.events.push(SessionEvent::Upserted(rec));
                    }
                }
            }
            Event::Delete(pod) => {
                if let Some(name) = pod.metadata.name.as_deref()
                    && self.drop_warm(name, pod.metadata.uid.as_deref())
                {
                    ch.warm_changed = true;
                }
                if let Some((id, mut e)) = self.entry_from(pod) {
                    let same = self
                        .live
                        .get(&id)
                        .is_none_or(|o| o.record.pod_uid == e.record.pod_uid);
                    if same && !self.ended_uid(&e.record.pod_uid) {
                        self.live.remove(&id);
                        e.local = false;
                        ch.gone.push(id);
                        ch.events
                            .push(SessionEvent::Ended(self.push_ended(&e, now)));
                    }
                }
            }
        }
        self.pods_watch_ok = true;
        ch
    }

    fn ended_uid(&self, uid: &str) -> bool {
        !uid.is_empty() && self.ended.iter().rev().any(|r| r.pod_uid == uid)
    }

    /// Remembers that a live session was Ready.
    pub fn note_ready(&mut self, r: &SessionRecord) {
        if r.state == SessionState::Ready {
            self.ever_ready.insert(r.spec.id.clone());
        }
    }

    /// Moves a session to the ended ring and returns its final record.
    pub fn push_ended(&mut self, e: &Entry, now: DateTime<Utc>) -> Arc<SessionRecord> {
        self.ever_ready.remove(&e.record.spec.id);
        let mut r = (*e.record).clone();
        if r.end_reason.is_none() {
            let (reason, message) =
                pod_failure(&e.pod).unwrap_or((EndReason::Unknown, String::new()));
            r.end_reason = Some(reason);
            if r.end_message.is_none() && !message.is_empty() {
                r.end_message = Some(message);
            }
        }
        r.state = SessionState::Ended;
        r.ended_at = Some(deletion_requested_at(&e.pod).unwrap_or(now));
        r.attachments.clear();
        let r = Arc::new(r);
        if self.ended.len() >= RECENTLY_ENDED_CAPACITY {
            self.ended.pop_front();
        }
        self.ended.push_back(r.clone());
        r
    }

    /// Inserts a pod this replica just created unless the watch already knows it (or saw it
    /// deleted). Returns the record to announce, if any.
    pub fn insert_created(&mut self, pod: Pod) -> Option<Arc<SessionRecord>> {
        let (id, mut e) = self.entry_from(pod)?;
        if self.live.contains_key(&id) || self.ended_uid(&e.record.pod_uid) {
            return None;
        }
        e.local = true;
        let r = e.record.clone();
        self.note_ready(&r);
        self.live.insert(id, e);
        Some(r)
    }

    /// Inserts a warm pod this replica just claimed (removing it from the warm pods) unless the
    /// watch already delivered the claim. Returns the record to announce, if any.
    pub fn insert_claimed(&mut self, pod: Pod) -> Option<Arc<SessionRecord>> {
        let name = pod.metadata.name.clone().unwrap_or_default();
        let uid = pod.metadata.uid.clone();
        let (id, mut e) = self.entry_from(pod)?;
        self.drop_warm(&name, uid.as_deref());
        if self.live.contains_key(&id) || self.ended_uid(&e.record.pod_uid) {
            return None;
        }
        e.local = true;
        let r = e.record.clone();
        self.note_ready(&r);
        self.live.insert(id, e);
        Some(r)
    }

    /// Inserts a warm pod this replica just created unless the watch already knows it.
    pub fn insert_warm(&mut self, pod: Pod) {
        let Some(name) = pod.metadata.name.clone() else {
            return;
        };
        if self.warm.contains_key(&name) {
            return;
        }
        if let Some(w) = self.warm_from(&pod) {
            self.warm.insert(name, w);
        }
    }

    /// Applies one slot Lease watch event.
    pub fn apply_lease_event(&mut self, ev: Event<Lease>) {
        match ev {
            Event::Init => self.slots_init = Some(BTreeMap::new()),
            Event::InitApply(l) => {
                if let (Some(buf), Some((name, s))) =
                    (self.slots_init.as_mut(), slot_from(&l, &self.instance))
                {
                    buf.insert(name, s);
                }
            }
            Event::InitDone => {
                self.slots = self.slots_init.take().unwrap_or_default();
                self.slots_synced = true;
            }
            Event::Apply(l) => {
                if let Some((name, s)) = slot_from(&l, &self.instance) {
                    self.slots.insert(name, s);
                }
            }
            Event::Delete(l) => {
                if let Some((name, s)) = slot_from(&l, &self.instance)
                    && self.slots.get(&name).is_some_and(|o| o.uid == s.uid)
                {
                    self.slots.remove(&name);
                }
            }
        }
        self.slots_watch_ok = true;
    }

    /// Slot numbers of `team` in the cache.
    pub fn taken_slots(&self, team: &TeamName) -> Vec<u32> {
        self.slots
            .values()
            .filter(|s| &s.team == team)
            .map(|s| s.n)
            .collect()
    }

    /// Slot Leases held by a session.
    pub fn slots_of(&self, id: &SessionId) -> Vec<(String, Slot)> {
        self.slots
            .iter()
            .filter(|(_, s)| s.holder.as_deref() == Some(id.as_str()))
            .map(|(n, s)| (n.clone(), s.clone()))
            .collect()
    }

    /// Held slot Leases per team.
    pub fn slots_per_team(&self) -> BTreeMap<TeamName, u32> {
        let mut m = BTreeMap::new();
        for s in self.slots.values() {
            *m.entry(s.team.clone()).or_insert(0) += 1;
        }
        m
    }
}

/// Whether `have` stays the session of its id rather than `other` during a relist: the pod the
/// cache already had, else the older pod (a shadow is created after the session it copies),
/// else the first listed.
fn prefer_first(have: &Entry, other: &Entry, previous_uid: Option<&str>) -> bool {
    if let Some(p) = previous_uid {
        if other.record.pod_uid == p {
            return false;
        }
        if have.record.pod_uid == p {
            return true;
        }
    }
    let created = |e: &Entry| e.pod.metadata.creation_timestamp.as_ref().map(to_chrono);
    match (created(have), created(other)) {
        (Some(a), Some(b)) => a <= b,
        _ => true,
    }
}

fn warn_shadow(id: &SessionId, ignored: &Entry) {
    tracing::warn!(
        session_id = %id,
        pod = %ignored.record.pod_name,
        "ignoring a second pod with the id of a live session"
    );
}

/// Hex characters of the instance hash in slot Lease names.
const SLOT_INSTANCE_HEX: usize = 8;

fn instance_hash(instance: &str) -> String {
    let h = Sha256::digest(instance.as_bytes());
    h.iter()
        .take(SLOT_INSTANCE_HEX / 2)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Name of a team's slot Lease (K-10): `fs-slot-<8 hex of SHA-256(instance)>-<team>-<n>`, so
/// installations with different `sessions.instance` values that share a sessions namespace never
/// claim each other's slots. The hash keeps the name a valid DNS subdomain whatever the instance
/// (a label value may hold upper case and `_`) and makes the parts unambiguous.
pub fn slot_lease_name(instance: &str, team: &TeamName, n: u32) -> String {
    format!("fs-slot-{}-{team}-{n}", instance_hash(instance))
}

/// The team and number of a slot Lease of `instance`: names from [`slot_lease_name`], and the
/// `fs-slot-<team>-<n>` names of earlier releases (Leases of a rolling update; the watch only
/// lists Leases labelled with this instance), so both count as taken.
pub fn parse_slot_lease_name(instance: &str, name: &str) -> Option<(TeamName, u32)> {
    let rest = name.strip_prefix("fs-slot-")?;
    let h = instance_hash(instance);
    if let Some(tail) = rest
        .strip_prefix(h.as_str())
        .and_then(|r| r.strip_prefix('-'))
        && let Some(parsed) = parse_team_slot(tail)
    {
        return Some(parsed);
    }
    parse_team_slot(rest)
}

/// `<team>-<n>`: the tail of a slot Lease name; `n` without leading zeros.
fn parse_team_slot(tail: &str) -> Option<(TeamName, u32)> {
    let (team, n) = tail.rsplit_once('-')?;
    if n.len() > 1 && n.starts_with('0') {
        return None;
    }
    Some((TeamName::parse(team).ok()?, n.parse().ok()?))
}

/// The name and parsed content of a slot Lease of `instance`.
pub(crate) fn slot_from(l: &Lease, instance: &str) -> Option<(String, Slot)> {
    let name = l.metadata.name.clone()?;
    let (team, n) = parse_slot_lease_name(instance, &name)?;
    Some((
        name,
        Slot {
            team,
            n,
            holder: l.spec.as_ref().and_then(|s| s.holder_identity.clone()),
            uid: l.metadata.uid.clone().unwrap_or_default(),
            created: l.metadata.creation_timestamp.as_ref().map(to_chrono),
        },
    ))
}

/// When the pod's deletion was requested, as the API server recorded it: `deletionTimestamp`
/// minus the grace period. Every replica derives the same end time from it, so copies of one
/// end (for example FastProof signals) carry the same `at`.
fn deletion_requested_at(pod: &k8s_openapi::api::core::v1::Pod) -> Option<DateTime<Utc>> {
    let at = to_chrono(pod.metadata.deletion_timestamp.as_ref()?);
    let grace = pod
        .metadata
        .deletion_grace_period_seconds
        .unwrap_or(0)
        .max(0);
    Some(at - chrono::Duration::seconds(grace))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pod::build_session_pod;
    use crate::test_support::{config, playwright_spec};
    use faststeer_core::labels;
    use serde_json::json;

    fn pod(uid: &str) -> (SessionId, Pod) {
        let spec = playwright_spec("web");
        let mut p = build_session_pod(&spec, &config(), Utc::now()).unwrap();
        p.metadata.uid = Some(uid.into());
        (spec.id, p)
    }

    fn ready(mut p: Pod) -> Pod {
        p.status = Some(
            serde_json::from_value(json!({"phase": "Running", "podIP": "198.51.100.9",
                "conditions": [{"type": "Ready", "status": "True"}]}))
            .unwrap(),
        );
        p
    }

    fn kinds(ch: &PodChange) -> Vec<(&'static str, SessionState)> {
        ch.events
            .iter()
            .map(|e| match e {
                SessionEvent::Upserted(r) => ("upserted", r.state),
                SessionEvent::Ended(r) => ("ended", r.state),
            })
            .collect()
    }

    #[test]
    fn watch_events_and_relist_diff() {
        let now = Utc::now();
        let mut c = Cache::default();
        let (a, pa) = pod("ua");
        let (b, pb) = pod("ub");
        c.apply_pod_event(Event::Init, now);
        c.apply_pod_event(Event::InitApply(pa.clone()), now);
        c.apply_pod_event(Event::InitApply(pb.clone()), now);
        assert!(!c.pods_synced);
        let ch = c.apply_pod_event(Event::InitDone, now);
        assert_eq!(kinds(&ch).len(), 2);
        assert!(c.pods_synced && c.live.len() == 2);

        let ch = c.apply_pod_event(Event::Apply(pa.clone()), now);
        assert!(ch.events.is_empty(), "unchanged pods are not announced");
        let ch = c.apply_pod_event(Event::Apply(ready(pa.clone())), now);
        assert_eq!(kinds(&ch), vec![("upserted", SessionState::Ready)]);

        // A relist that no longer contains b: b ended, a unchanged.
        c.apply_pod_event(Event::Init, now);
        c.apply_pod_event(Event::InitApply(ready(pa.clone())), now);
        assert_eq!(c.live.len(), 2, "the old cache is served during a relist");
        let ch = c.apply_pod_event(Event::InitDone, now);
        assert_eq!(kinds(&ch), vec![("ended", SessionState::Ended)]);
        assert_eq!(ch.gone, vec![b.clone()]);
        assert_eq!(c.ended.back().unwrap().end_reason, Some(EndReason::Unknown));
        assert!(c.live.contains_key(&a) && !c.live.contains_key(&b));

        let ch = c.apply_pod_event(Event::Delete(ready(pa.clone())), now);
        assert_eq!(kinds(&ch), vec![("ended", SessionState::Ended)]);
        assert!(c.live.is_empty());
        // A late Apply of a deleted pod is ignored; so is a create insert.
        assert!(
            c.apply_pod_event(Event::Apply(pa.clone()), now)
                .events
                .is_empty()
        );
        assert!(c.insert_created(pa).is_none());
        assert_eq!(c.ended.len(), 2);
    }

    #[test]
    fn local_entries_survive_a_relist_that_missed_them() {
        let now = Utc::now();
        let mut c = Cache::default();
        let (a, pa) = pod("ua");
        assert!(c.insert_created(pa.clone()).is_some());
        assert!(c.insert_created(pa.clone()).is_none());
        c.apply_pod_event(Event::Init, now);
        let ch = c.apply_pod_event(Event::InitDone, now);
        assert!(ch.events.is_empty());
        assert!(c.live[&a].local);
        c.apply_pod_event(Event::Apply(pa), now);
        assert!(!c.live[&a].local);
    }

    #[test]
    fn ended_reason_from_pod_status() {
        let now = Utc::now();
        let mut c = Cache::default();
        let (_, mut p) = pod("u1");
        c.apply_pod_event(Event::Apply(p.clone()), now);
        p.status = Some(
            serde_json::from_value(json!({"phase": "Failed", "containerStatuses": [{
                "name": "browser", "image": "x", "imageID": "", "ready": false, "restartCount": 0,
                "state": {"terminated": {"exitCode": 137, "reason": "OOMKilled"}}}]}))
            .unwrap(),
        );
        let ch = c.apply_pod_event(Event::Delete(p), now);
        let r = ch.events[0].record();
        assert_eq!(r.end_reason, Some(EndReason::OomKilled));
        assert_eq!(
            r.end_message.as_deref(),
            Some("container browser exited with code 137 (OOMKilled)")
        );
        assert_eq!(r.ended_at, Some(now));
    }

    #[test]
    fn ended_at_is_the_deletion_request_every_replica_sees() {
        let (_, mut p) = pod("u1");
        p.metadata.deletion_timestamp =
            Some(serde_json::from_value(json!("2026-12-06T05:50:45Z")).unwrap());
        p.metadata.deletion_grace_period_seconds = Some(5);
        let at = |now: DateTime<Utc>| {
            let mut c = Cache::default();
            c.apply_pod_event(Event::Apply(p.clone()), now);
            let ch = c.apply_pod_event(Event::Delete(p.clone()), now);
            ch.events[0].record().ended_at
        };
        let first = at(Utc::now());
        let second = at(Utc::now() + chrono::Duration::milliseconds(700));
        assert_eq!(first, second);
        assert_eq!(
            first.map(|t| t.to_rfc3339()),
            Some("2026-12-06T05:50:40+00:00".to_string())
        );
    }

    #[test]
    fn slot_cache() {
        let lease = |name: &str, holder: &str, uid: &str| -> Lease {
            serde_json::from_value(json!({"metadata": {"name": name, "uid": uid},
                "spec": {"holderIdentity": holder}}))
            .unwrap()
        };
        let mut c = Cache::default();
        let web = TeamName::parse("web").unwrap();
        c.apply_lease_event(Event::Init);
        c.apply_lease_event(Event::InitApply(lease(
            &slot_lease_name("", &web, 0),
            "a",
            "u0",
        )));
        c.apply_lease_event(Event::InitApply(lease("unrelated", "a", "u9")));
        c.apply_lease_event(Event::InitDone);
        c.apply_lease_event(Event::Apply(lease(
            &slot_lease_name("", &web, 2),
            "b",
            "u2",
        )));
        assert_eq!(c.taken_slots(&web), vec![0, 2]);
        assert_eq!(c.slots_per_team()[&web], 2);
        let id = SessionId::generate();
        assert!(c.slots_of(&id).is_empty());
        // A delete of an older Lease with the same name keeps the newer one.
        c.apply_lease_event(Event::Delete(lease(
            &slot_lease_name("", &web, 2),
            "b",
            "old",
        )));
        assert_eq!(c.taken_slots(&web), vec![0, 2]);
        c.apply_lease_event(Event::Delete(lease(
            &slot_lease_name("", &web, 2),
            "b",
            "u2",
        )));
        assert_eq!(c.taken_slots(&web), vec![0]);
    }

    /// K-04: with a seal key, a pod with session labels but no valid seal (made by anyone who can
    /// create pods in the sessions namespace) is not a session; a sealed pod is; and a new pod
    /// with the id of a session that already ended here never brings it back.
    #[test]
    fn k_04_unsealed_or_resurrected_pods_are_not_sessions() {
        use crate::seal::{SealKey, seal_pod};
        let key = SealKey::new(&[7u8; 32]).unwrap();
        let now = Utc::now();
        let mut c = Cache::new("faststeer".into(), Some(key.clone()));
        c.apply_pod_event(Event::Init, now);
        c.apply_pod_event(Event::InitDone, now);

        let (planted_id, mut planted) = pod("u-planted");
        planted.metadata.annotations.as_mut().unwrap().insert(
            crate::seal::SEAL_ANNOTATION.into(),
            format!("v1.{}.{}", now.timestamp(), "0".repeat(64)),
        );
        let ch = c.apply_pod_event(Event::Apply(planted), now);
        assert!(ch.events.is_empty() && !c.live.contains_key(&planted_id));
        let (unsealed_id, unsealed) = pod("u-unsealed");
        c.apply_pod_event(Event::Apply(unsealed.clone()), now);
        assert!(!c.live.contains_key(&unsealed_id));
        assert!(c.insert_created(unsealed).is_none());

        let (id, mut p) = pod("u-real");
        seal_pod(&key, &mut p, now);
        let ch = c.apply_pod_event(Event::Apply(p.clone()), now);
        assert_eq!(kinds(&ch), vec![("upserted", SessionState::Starting)]);
        // A tampered owner on the real pod is ignored; the cached record stays.
        let mut tampered = p.clone();
        tampered.metadata.annotations.as_mut().unwrap().insert(
            labels::annotation::OWNER.into(),
            "mallory@example.com".into(),
        );
        c.apply_pod_event(Event::Apply(tampered), now);
        assert_eq!(c.live[&id].record.spec.owner.name, "alice@example.com");
        // The session ends; a copy of its sealed pod with a new uid is not taken back.
        c.apply_pod_event(Event::Delete(p.clone()), now);
        assert!(!c.live.contains_key(&id));
        let mut copy = p;
        copy.metadata.uid = Some("u-copy".into());
        let ch = c.apply_pod_event(Event::Apply(copy), now);
        assert!(ch.events.is_empty() && !c.live.contains_key(&id));
    }

    /// K-10: slot Lease names carry the instance, so two installations with the same team name
    /// in one sessions namespace do not block each other's slots; Leases named by earlier
    /// releases (no instance) still count as taken during a rolling update.
    #[test]
    fn k_10_slot_lease_names_include_the_instance() {
        let web = TeamName::parse("web").unwrap();
        let a = slot_lease_name("faststeer", &web, 0);
        let b = slot_lease_name("faststeer-b", &web, 0);
        assert_ne!(a, b);
        assert_eq!(a, "fs-slot-e3fa9d0e-web-0");
        for inst in ["faststeer", "Upper_Case.inst", ""] {
            let name = slot_lease_name(inst, &web, 12);
            assert!(
                name.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'),
                "{name}"
            );
            assert_eq!(parse_slot_lease_name(inst, &name), Some((web.clone(), 12)));
        }
        let dash = TeamName::parse("team-a").unwrap();
        assert_eq!(
            parse_slot_lease_name("x", &slot_lease_name("x", &dash, 3)),
            Some((dash, 3))
        );
        // Earlier releases' names.
        assert_eq!(
            parse_slot_lease_name("faststeer", "fs-slot-web-1"),
            Some((web.clone(), 1))
        );
        for bad in [
            "fs-slot-web-01",
            "fs-slot--3",
            "fs-slot-web",
            "fs-replica-x",
            "fs-slot-e3fa9d0e-web-03",
        ] {
            assert_eq!(parse_slot_lease_name("faststeer", bad), None, "{bad}");
        }
        let mut c = Cache {
            instance: "faststeer".into(),
            ..Default::default()
        };
        let lease = |name: &str| -> Lease {
            serde_json::from_value(json!({"metadata": {"name": name, "uid": name},
                "spec": {"holderIdentity": "h"}}))
            .unwrap()
        };
        c.apply_lease_event(Event::Init);
        c.apply_lease_event(Event::InitApply(lease(&a)));
        c.apply_lease_event(Event::InitApply(lease("fs-slot-web-1")));
        c.apply_lease_event(Event::InitDone);
        assert_eq!(c.taken_slots(&web), vec![0, 1]);
    }
}

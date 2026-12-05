//! The watch cache: live session pods, the ring of recently ended sessions and the slot Leases
//! of this installation. Fed by watch events; every change that a client can observe becomes a
//! [`SessionEvent`].

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use faststeer_core::backend::RECENTLY_ENDED_CAPACITY;
use faststeer_core::labels::{self, label};
use faststeer_core::{EndReason, SessionEvent, SessionId, SessionRecord, SessionState, TeamName};
use k8s_openapi::api::coordination::v1::Lease;
use k8s_openapi::api::core::v1::Pod;
use kube::runtime::watcher::Event;

use crate::record::{pod_failure, to_chrono, try_record_from_pod};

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
    pub live: BTreeMap<SessionId, Entry>,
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
}

impl Cache {
    pub fn synced(&self) -> bool {
        self.pods_synced && self.slots_synced && self.pods_watch_ok && self.slots_watch_ok
    }

    fn entry_from(pod: Pod) -> Option<(SessionId, Entry)> {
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
            Event::Init => self.pods_init = Some(BTreeMap::new()),
            Event::InitApply(pod) => {
                if let (Some(buf), Some((id, e))) = (self.pods_init.as_mut(), Self::entry_from(pod))
                {
                    buf.insert(id, e);
                }
            }
            Event::InitDone => {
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
                self.pods_synced = true;
            }
            Event::Apply(pod) => {
                if let Some((id, e)) = Self::entry_from(pod)
                    && !self.ended_uid(&e.record.pod_uid)
                {
                    let changed = self.live.get(&id).is_none_or(|o| o.record != e.record);
                    let rec = e.record.clone();
                    self.live.insert(id, e);
                    if changed {
                        ch.events.push(SessionEvent::Upserted(rec));
                    }
                }
            }
            Event::Delete(pod) => {
                if let Some((id, mut e)) = Self::entry_from(pod) {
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

    /// Moves a session to the ended ring and returns its final record.
    pub fn push_ended(&mut self, e: &Entry, now: DateTime<Utc>) -> Arc<SessionRecord> {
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
        r.ended_at = Some(now);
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
        let (id, mut e) = Self::entry_from(pod)?;
        if self.live.contains_key(&id) || self.ended_uid(&e.record.pod_uid) {
            return None;
        }
        e.local = true;
        let r = e.record.clone();
        self.live.insert(id, e);
        Some(r)
    }

    /// Applies one slot Lease watch event.
    pub fn apply_lease_event(&mut self, ev: Event<Lease>) {
        match ev {
            Event::Init => self.slots_init = Some(BTreeMap::new()),
            Event::InitApply(l) => {
                if let (Some(buf), Some((name, s))) = (self.slots_init.as_mut(), slot_from(&l)) {
                    buf.insert(name, s);
                }
            }
            Event::InitDone => {
                self.slots = self.slots_init.take().unwrap_or_default();
                self.slots_synced = true;
            }
            Event::Apply(l) => {
                if let Some((name, s)) = slot_from(&l) {
                    self.slots.insert(name, s);
                }
            }
            Event::Delete(l) => {
                if let Some((name, s)) = slot_from(&l)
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

/// The name and parsed content of a slot Lease.
pub(crate) fn slot_from(l: &Lease) -> Option<(String, Slot)> {
    let name = l.metadata.name.clone()?;
    let (team, n) = labels::parse_slot_lease_name(&name)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pod::build_session_pod;
    use crate::test_support::{config, playwright_spec};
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
    fn slot_cache() {
        let lease = |name: &str, holder: &str, uid: &str| -> Lease {
            serde_json::from_value(json!({"metadata": {"name": name, "uid": uid},
                "spec": {"holderIdentity": holder}}))
            .unwrap()
        };
        let mut c = Cache::default();
        let web = TeamName::parse("web").unwrap();
        c.apply_lease_event(Event::Init);
        c.apply_lease_event(Event::InitApply(lease("fs-slot-web-0", "a", "u0")));
        c.apply_lease_event(Event::InitApply(lease("unrelated", "a", "u9")));
        c.apply_lease_event(Event::InitDone);
        c.apply_lease_event(Event::Apply(lease("fs-slot-web-2", "b", "u2")));
        assert_eq!(c.taken_slots(&web), vec![0, 2]);
        assert_eq!(c.slots_per_team()[&web], 2);
        let id = SessionId::generate();
        assert!(c.slots_of(&id).is_empty());
        // A delete of an older Lease with the same name keeps the newer one.
        c.apply_lease_event(Event::Delete(lease("fs-slot-web-2", "b", "old")));
        assert_eq!(c.taken_slots(&web), vec![0, 2]);
        c.apply_lease_event(Event::Delete(lease("fs-slot-web-2", "b", "u2")));
        assert_eq!(c.taken_slots(&web), vec![0]);
    }
}

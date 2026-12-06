//! `attach`/`detach`: compare-and-swap patches of the `attachments` and `idle-since`
//! annotations (`30-interfaces.md` §5.2), conditioned on the pod's `resourceVersion`.

use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use faststeer_core::labels::{annotation, encode_attachments, format_time};
use faststeer_core::{BackendError, SessionId, SessionKind, SessionState};
use k8s_openapi::api::core::v1::Pod;
use kube::api::{Patch, PatchParams};
use serde_json::{Value, json};

use super::{CAS_ATTEMPTS, CallError, KubeBackend};
use crate::reaper::{Liveness, live_attachments};
use crate::record::try_record_from_pod;

/// Entries of replicas whose Lease expired this long ago are dropped by the next patch.
const PRUNE_DEAD_AFTER: chrono::Duration = chrono::Duration::seconds(30);

enum Step {
    Done(Option<Value>),
    Refuse(BackendError),
}

impl KubeBackend {
    /// Liveness of every replica in `attachments`, from the last replica list.
    fn liveness_of(
        &self,
        attachments: &BTreeMap<String, u32>,
        now: DateTime<Utc>,
    ) -> BTreeMap<String, Liveness> {
        let mut view = self.replicas();
        attachments
            .keys()
            .map(|r| (r.clone(), view.liveness(r, &self.replica.pod_name, now)))
            .collect()
    }

    /// The patch for one attach (`delta` 1) or detach (`delta` -1) on `pod`, or why not.
    fn attachment_step(&self, pod: &Pod, delta: i32, now: DateTime<Utc>) -> Step {
        let rec = match try_record_from_pod(pod) {
            Ok(r) => r,
            Err(e) => {
                return Step::Refuse(BackendError::Unavailable(format!(
                    "the session pod has unreadable metadata: {e}"
                )));
            }
        };
        let ending = rec.end_reason.is_some() || pod.metadata.deletion_timestamp.is_some();
        if delta > 0 && (ending || rec.state != SessionState::Ready) {
            return Step::Refuse(BackendError::Conflict);
        }
        if delta < 0 && ending {
            return Step::Done(None);
        }
        let replicas = self.liveness_of(&rec.attachments, now);
        let (live, _) = live_attachments(&rec.attachments, &replicas, now);
        if delta > 0
            && rec.spec.kind == SessionKind::Cdp
            && live >= self.cfg.cdp.max_control_connections
        {
            return Step::Refuse(BackendError::Conflict);
        }
        let me = self.replica.pod_name.as_str();
        let mut att: BTreeMap<String, u32> = rec
            .attachments
            .iter()
            .filter(|(r, _)| {
                !matches!(replicas.get(*r), Some(Liveness::Dead { since }) if now - *since >= PRUNE_DEAD_AFTER)
            })
            .map(|(r, n)| (r.clone(), *n))
            .collect();
        let mine = att.get(me).copied().unwrap_or(0);
        if delta < 0 && mine == 0 {
            return Step::Done(None);
        }
        let next = if delta > 0 {
            mine.saturating_add(1)
        } else {
            mine - 1
        };
        if next == 0 {
            att.remove(me);
        } else {
            att.insert(me.to_string(), next);
        }
        let live_after = if delta > 0 {
            live + 1
        } else {
            live.saturating_sub(1)
        };
        let idle_since = if live_after == 0 {
            Value::String(format_time(now))
        } else {
            Value::Null
        };
        let mut meta = json!({"annotations": {
            annotation::ATTACHMENTS: encode_attachments(&att),
            annotation::IDLE_SINCE: idle_since,
        }});
        if let Some(rv) = &pod.metadata.resource_version {
            meta["resourceVersion"] = json!(rv);
        }
        Step::Done(Some(json!({ "metadata": meta })))
    }

    /// One attach or detach with compare-and-swap retries. A detach of a session that is gone
    /// or ending succeeds without a write.
    pub(super) async fn change_attachments(
        &self,
        id: &SessionId,
        delta: i32,
    ) -> Result<(), BackendError> {
        let cached = self.lock().live.get(id).map(|e| e.pod.clone());
        let Some(mut current) = cached else {
            return if delta > 0 {
                Err(BackendError::NotFound)
            } else {
                Ok(())
            };
        };
        let gone = || {
            if delta > 0 {
                Err(BackendError::NotFound)
            } else {
                Ok(())
            }
        };
        let uid = current.metadata.uid.clone().unwrap_or_default();
        let name = current
            .metadata
            .name
            .clone()
            .unwrap_or_else(|| id.pod_name());
        for _ in 0..CAS_ATTEMPTS {
            let patch = match self.attachment_step(&current, delta, Utc::now()) {
                Step::Refuse(e) => return Err(e),
                Step::Done(None) => return Ok(()),
                Step::Done(Some(p)) => p,
            };
            match self
                .call(
                    "patch",
                    "pods",
                    self.pods
                        .patch(&name, &PatchParams::default(), &Patch::Merge(&patch)),
                )
                .await
            {
                Ok(p) => {
                    self.apply_own_write(p);
                    return Ok(());
                }
                Err(e) if e.code() == Some(404) => return gone(),
                Err(e) if e.code() == Some(409) => {
                    match self
                        .call("get", "pods", self.pods.get_opt(&name))
                        .await
                        .map_err(CallError::into_backend)?
                    {
                        Some(p) if p.metadata.uid.as_deref() == Some(uid.as_str()) => {
                            current = Arc::new(p);
                        }
                        _ => return gone(),
                    }
                }
                Err(e) => return Err(e.into_backend()),
            }
        }
        Err(BackendError::Unavailable(
            "the session's attachments kept changing concurrently; try again".into(),
        ))
    }
}

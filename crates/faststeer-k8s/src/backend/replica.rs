//! The replica Lease (`30-interfaces.md` §5.3): `fs-replica-<pod>` in the broker namespace,
//! renewed every 10 s for 30 s, owned by the broker pod so it is garbage collected with it.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use faststeer_core::labels::{self, label};
use k8s_openapi::api::coordination::v1::Lease;
use kube::api::{ListParams, Patch, PatchParams, PostParams};
use serde_json::json;

use super::{CallError, KubeBackend};
use crate::reaper::Liveness;

/// Label on replica Leases.
pub const REPLICA_LABEL: &str = "faststeer.franshub.io/replica";
/// `leaseDurationSeconds` of replica Leases.
pub const REPLICA_LEASE_SECONDS: i64 = 30;
/// Renewal interval of the replica Lease.
pub const REPLICA_RENEW: std::time::Duration = std::time::Duration::from_secs(10);

/// Replica liveness as last listed, with the time each missing replica was first noticed.
#[derive(Clone, Debug, Default)]
pub(crate) struct ReplicaView {
    /// Replica pod name -> Lease expiry.
    pub expires: BTreeMap<String, DateTime<Utc>>,
    /// Replicas named by sessions but without a Lease -> first noticed.
    pub missing_since: BTreeMap<String, DateTime<Utc>>,
    /// Whether `expires` comes from a successful list.
    pub listed: bool,
}

impl ReplicaView {
    /// Liveness of `name`; `me` is always alive. A replica without a Lease counts as dead since
    /// it was first noticed missing.
    pub fn liveness(&mut self, name: &str, me: &str, now: DateTime<Utc>) -> Liveness {
        if name == me {
            return Liveness::Alive;
        }
        if let Some(exp) = self.expires.get(name) {
            return if *exp > now {
                Liveness::Alive
            } else {
                Liveness::Dead { since: *exp }
            };
        }
        let since = *self.missing_since.entry(name.to_string()).or_insert(now);
        Liveness::Dead { since }
    }

    /// Replaces the listed Leases; forgets missing replicas that have a Lease again.
    pub fn update(&mut self, expires: BTreeMap<String, DateTime<Utc>>) {
        self.missing_since.retain(|n, _| !expires.contains_key(n));
        self.expires = expires;
        self.listed = true;
    }
}

/// Expiry of a replica Lease: `renewTime` (or `acquireTime`) plus `leaseDurationSeconds`.
pub(crate) fn lease_expiry(l: &Lease) -> Option<(String, DateTime<Utc>)> {
    let s = l.spec.as_ref()?;
    let holder = s.holder_identity.clone()?;
    let t = s.renew_time.as_ref().or(s.acquire_time.as_ref())?;
    let renewed = DateTime::from_timestamp(t.0.as_second(), t.0.subsec_nanosecond().max(0) as u32)?;
    let dur = i64::from(
        s.lease_duration_seconds
            .unwrap_or(REPLICA_LEASE_SECONDS as i32),
    );
    Some((holder, renewed + chrono::Duration::seconds(dur)))
}

fn micro_time(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
}

impl KubeBackend {
    fn replica_lease_name(&self) -> String {
        labels::replica_lease_name(&self.replica.pod_name)
    }

    fn replica_lease(&self, now: DateTime<Utc>) -> serde_json::Value {
        let mut meta = json!({
            "name": self.replica_lease_name(),
            "namespace": self.broker_namespace,
            "labels": {
                labels::MANAGED_BY: labels::MANAGED_BY_VALUE,
                label::INSTANCE: self.cfg.sessions.instance,
                REPLICA_LABEL: "true",
            },
        });
        if !self.replica.pod_uid.is_empty() {
            meta["ownerReferences"] = json!([{
                "apiVersion": "v1", "kind": "Pod",
                "name": self.replica.pod_name, "uid": self.replica.pod_uid,
            }]);
        }
        json!({
            "apiVersion": "coordination.k8s.io/v1",
            "kind": "Lease",
            "metadata": meta,
            "spec": {
                "holderIdentity": self.replica.pod_name,
                "leaseDurationSeconds": REPLICA_LEASE_SECONDS,
                "acquireTime": micro_time(now),
                "renewTime": micro_time(now),
            },
        })
    }

    /// Renews (or creates) this replica's Lease. `duration` overrides the Lease duration (1 s
    /// on shutdown, so the other replicas see this one gone at once).
    pub(super) async fn renew_replica_lease(&self, duration: Option<i64>) -> Result<(), CallError> {
        let now = Utc::now();
        let name = self.replica_lease_name();
        let patch = json!({"spec": {
            "holderIdentity": self.replica.pod_name,
            "leaseDurationSeconds": duration.unwrap_or(REPLICA_LEASE_SECONDS),
            "renewTime": micro_time(now),
        }});
        match self
            .call(
                "patch",
                "leases",
                self.replica_leases
                    .patch(&name, &PatchParams::default(), &Patch::Merge(&patch)),
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if e.code() == Some(404) && duration.is_none() => {
                let lease: Lease =
                    serde_json::from_value(self.replica_lease(now)).unwrap_or_default();
                match self
                    .call(
                        "create",
                        "leases",
                        self.replica_leases.create(&PostParams::default(), &lease),
                    )
                    .await
                {
                    Ok(_) => Ok(()),
                    Err(CallError::Api(s)) if s.is_already_exists() => Ok(()),
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        }
    }

    pub(super) async fn replica_loop(
        self: std::sync::Arc<Self>,
        shutdown: tokio_util::sync::CancellationToken,
    ) {
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = tokio::time::sleep(REPLICA_RENEW) => {}
            }
            if let Err(e) = self.renew_replica_lease(None).await {
                tracing::warn!(error = ?e, "could not renew the replica lease");
            }
        }
        if let Err(e) = self.renew_replica_lease(Some(1)).await {
            tracing::debug!(error = ?e, "could not expire the replica lease on shutdown");
        }
    }

    /// Lists the replica Leases of this installation into the replica view. On failure the
    /// view is marked unlisted and the reaper skips decisions that depend on it.
    pub(super) async fn refresh_replicas(&self) -> bool {
        let lp = ListParams::default().labels(&format!(
            "{}={},{REPLICA_LABEL}=true",
            label::INSTANCE,
            self.cfg.sessions.instance
        ));
        match self
            .call("list", "leases", self.replica_leases.list(&lp))
            .await
        {
            Ok(list) => {
                let expires = list.items.iter().filter_map(lease_expiry).collect();
                self.replicas().update(expires);
                true
            }
            Err(e) => {
                tracing::warn!(error = ?e, "could not list the replica leases");
                self.replicas().listed = false;
                false
            }
        }
    }
}

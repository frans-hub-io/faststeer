//! The seam to the platform stores: managed API tokens (`franshub_auth::TokenStore`), OIDC
//! sign-in sessions (`franshub_oidc::SessionStore`) and the owners of user names
//! (`franshub_oidc::IdentityStore`). `platform.store: memory` uses the platform's
//! in-memory stores (one replica); `kube` uses agent K's `KubeSecretStore`, which implements all
//! three; [`StoreMaintenance`] is implemented for it here.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use franshub_auth::{MemoryTokenStore, TokenStore};
use franshub_oidc::{IdentityStore, MemoryIdentityStore, MemorySessionStore, SessionStore};
use tokio_util::sync::CancellationToken;

/// How often expired items are purged from the store (`30-interfaces.md` §10).
pub const PURGE_EVERY: Duration = Duration::from_secs(600);

/// Most OIDC sign-in sessions and pending logins kept by the in-memory store.
pub const MEMORY_SESSIONS: usize = 10_000;

/// Periodic clean-up of a store.
#[async_trait]
pub trait StoreMaintenance: Send + Sync + 'static {
    /// Deletes expired items; returns how many.
    async fn purge(&self) -> anyhow::Result<u64>;
}

/// The stores the platform is built with.
#[derive(Clone)]
pub struct Stores {
    /// Managed API tokens.
    pub tokens: Arc<dyn TokenStore>,
    /// OIDC sign-in sessions and pending logins.
    pub sessions: Arc<dyn SessionStore>,
    /// Which subject of the identity provider owns a user name.
    pub identities: Arc<dyn IdentityStore>,
    /// Purged every [`PURGE_EVERY`] when set.
    pub maintenance: Option<Arc<dyn StoreMaintenance>>,
}

impl Stores {
    /// The platform's in-memory stores (per replica).
    pub fn memory() -> Self {
        Self {
            tokens: Arc::new(MemoryTokenStore::default()),
            sessions: Arc::new(MemorySessionStore::new(MEMORY_SESSIONS, MEMORY_SESSIONS)),
            identities: Arc::new(MemoryIdentityStore::default()),
            maintenance: None,
        }
    }

    /// One store implementing the three traits and the maintenance (K's `KubeSecretStore`).
    pub fn shared<S>(store: Arc<S>) -> Self
    where
        S: TokenStore + SessionStore + IdentityStore + StoreMaintenance,
    {
        Self {
            tokens: store.clone(),
            sessions: store.clone(),
            identities: store.clone(),
            maintenance: Some(store),
        }
    }

    /// Runs the store's purge every [`PURGE_EVERY`] until `stop`.
    pub fn spawn_maintenance(&self, stop: CancellationToken) {
        let Some(m) = self.maintenance.clone() else {
            return;
        };
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(PURGE_EVERY);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = stop.cancelled() => return,
                    _ = tick.tick() => {}
                }
                match m.purge().await {
                    Ok(0) => {}
                    Ok(n) => tracing::info!(deleted = n, "expired sign-ins and tokens purged"),
                    Err(e) => {
                        tracing::warn!(error = %format!("{e:#}"), "purging the platform store failed")
                    }
                }
            }
        });
    }
}

#[async_trait]
impl StoreMaintenance for faststeer_k8s::KubeSecretStore {
    async fn purge(&self) -> anyhow::Result<u64> {
        faststeer_k8s::KubeSecretStore::purge(self).await
    }
}

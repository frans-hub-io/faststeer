//! Proxies of FastSteer: Playwright upgrade pass-through, CDP terminate and filter, `/json`
//! rewriting and the live-view screencast client. They report to the server through
//! [`faststeer_core::hooks::ProxyHooks`].

use std::time::Duration;

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

pub use faststeer_core::hooks::{CloseCause, ConnInfo, ConnKind, ConnStats, NoopHooks, ProxyHooks};

pub mod budget;
pub mod cdp;
pub mod devtools;
pub mod devtools_forward;
mod error;
mod frames;
pub mod playwright;
mod pod_http;
pub mod screencast;
mod text;
mod tunnel;
mod upgrade;

pub use error::ProxyError;
pub use upgrade::{UpgradeOutcome, accept_key};

/// Timeouts of a proxied connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProxyLimits {
    /// TCP connect to the session pod.
    pub connect_timeout: Duration,
    /// From the start of the TCP connect until the pod's handshake answer (and, for a refusal, its
    /// body) is read.
    pub handshake_timeout: Duration,
    /// After one side closed cleanly, how long the other direction may still drain (the WebSocket
    /// close frame echo) before both connections are dropped.
    pub close_grace: Duration,
}

impl Default for ProxyLimits {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            handshake_timeout: Duration::from_secs(15),
            close_grace: Duration::from_secs(5),
        }
    }
}

/// What ends a proxied connection from the broker's side. Each signal maps to the
/// [`CloseCause`] reported to [`ProxyHooks::on_close`]. A bare [`CancellationToken`] converts
/// into a `Stop` that only knows about replica shutdown.
#[derive(Clone, Debug, Default)]
pub struct Stop {
    /// The replica is shutting down ([`CloseCause::Shutdown`]).
    pub shutdown: CancellationToken,
    /// The session was ended through the API or the reaper ([`CloseCause::SessionEnded`]).
    pub session_ended: CancellationToken,
    /// The session's max TTL ([`CloseCause::MaxTtl`]).
    pub deadline: Option<Instant>,
}

impl From<CancellationToken> for Stop {
    fn from(shutdown: CancellationToken) -> Self {
        Self {
            shutdown,
            ..Self::default()
        }
    }
}

impl Stop {
    /// Resolves when any signal fires, with the cause it stands for.
    pub async fn fired(&self) -> CloseCause {
        let deadline = async {
            match self.deadline {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => CloseCause::Shutdown,
            _ = self.session_ended.cancelled() => CloseCause::SessionEnded,
            _ = deadline => CloseCause::MaxTtl,
        }
    }
}

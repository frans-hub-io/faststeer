//! The FastSteer contract shared by every other crate of the workspace.
//!
//! `faststeer-core` performs no network or Kubernetes I/O. It holds the identifiers, the session
//! model and its state machine, the configuration model, the client-facing policies (TTL, labels,
//! Playwright launch options, navigation URLs, team choice), Playwright version routing, the error
//! codes, the names of pod labels and annotations, audit actions and metrics, the permission
//! catalog, the input limits, the DevTools forwarder handshake ([`devtools`], pure), the
//! [`backend::SessionBackend`] trait that `faststeer-k8s`
//! implements and the [`hooks::ProxyHooks`] trait that `faststeer-proxy` calls.
//!
//! With the `testing` feature, [`testing::FakeBackend`] is an in-memory backend for tests that run
//! without a cluster.

pub mod access;
pub mod audit;
pub mod backend;
pub mod config;
pub mod devtools;
pub mod error;
pub mod hooks;
pub mod ids;
pub mod labels;
pub mod limits;
pub mod metrics;
pub mod model;
pub mod playwright;
pub mod policy;
#[cfg(feature = "testing")]
pub mod testing;

pub use backend::{
    BackendError, BackendStatus, CreateOutcome, EgressStatus, ImageReadiness, SessionBackend,
    StartFailure, WarmPoolStatus,
};
pub use config::{Config, ConfigError};
pub use error::{ErrorCode, ErrorReply};
pub use ids::{ClientRef, IdError, ReplicaId, SessionId, SessionToken, TargetId, TeamName};
pub use model::{
    BrowserName, EndReason, Owner, PlaywrightMinor, ResolvedImage, Resources, SessionEvent,
    SessionFilter, SessionKind, SessionRecord, SessionSpec, SessionSpecView, SessionState,
    SessionView, TeamUsage, Ttl, Upstream,
};
pub use playwright::{ImageMap, UaVersion, VersionError};
pub use policy::{PolicyError, TeamPolicy};

/// The FastSteer version this crate belongs to.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

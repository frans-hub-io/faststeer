//! Proxies of FastSteer: Playwright upgrade pass-through, CDP terminate and filter, `/json`
//! rewriting and the live-view screencast client. They report to the server through
//! [`faststeer_core::hooks::ProxyHooks`].
//!
//! Placeholder: the implementation follows `30-interfaces.md` §11.

pub use faststeer_core::hooks::{CloseCause, ConnInfo, ConnKind, ConnStats, ProxyHooks};

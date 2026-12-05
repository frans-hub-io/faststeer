//! Kubernetes backend of FastSteer: implements [`faststeer_core::SessionBackend`] on session pods
//! and Leases, and the platform token and sign-in session stores on Secrets.
//!
//! Placeholder: the implementation follows `30-interfaces.md` §10.

pub use faststeer_core::SessionBackend;

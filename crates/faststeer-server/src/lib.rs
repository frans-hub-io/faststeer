//! The FastSteer server: platform wiring, the Playwright WebSocket route, the scheduler, the
//! proxy hooks (metrics, audit, attach and detach), `/api/v1/info`, the ops listener and the
//! `faststeer` command line.

pub mod app;
pub mod audit;
pub mod cli;
pub mod hooks;
pub mod info;
pub mod openapi;
pub mod ops;
pub mod playwright;
pub mod proxy;
pub mod refusal;
pub mod scheduler;
pub mod setup;
pub mod state;

/// The FastSteer version.
pub const VERSION: &str = faststeer_core::VERSION;

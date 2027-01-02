//! The FastSteer server: platform wiring, the Playwright and CDP routes, the REST API, the
//! scheduler, session tokens, the proxy hooks (metrics, audit, attach and detach),
//! `/api/v1/info`, the live view, MCP, FastProof signals, the embedded UI, the ops listener and
//! the `faststeer` command line.

pub mod app;
pub mod audit;
pub mod cdp;
pub mod cdp_proxy;
pub mod cli;
pub mod credentials;
pub mod edge;
pub mod events;
pub mod fastproof;
pub mod forward;
pub mod guard;
pub mod hooks;
pub mod info;
pub mod live_view;
pub mod mcp;
pub mod netsettle;
pub mod openapi;
pub mod ops;
pub mod playwright;
pub mod proxy;
pub mod ratelimit;
pub mod redact;
pub mod refusal;
pub mod scheduler;
pub mod session_auth;
pub mod sessions;
pub mod setup;
pub mod state;
pub mod stores;
pub mod ui;

/// The FastSteer version.
pub const VERSION: &str = faststeer_core::VERSION;

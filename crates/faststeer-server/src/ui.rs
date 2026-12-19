//! The embedded web UI: `ui/dist` (built by Vite) compiled into the binary with `rust-embed` and
//! served at `/` and on the UI's client-side routes (`/sessions`, `/sessions/{id}`, `/teams`,
//! `/tokens`, `/about`, and `/sso-not-configured` when OIDC is off) through
//! `franshub_http::spa_router`.
//!
//! Responses carry a strict CSP (scripts, styles, fonts and requests from the same origin only,
//! no inline scripts; `img-src` adds `blob:` for live-view frames; `style-src` gets a fresh nonce
//! per `index.html`, written where the page has `__CSP_NONCE__`), `X-Content-Type-Options:
//! nosniff`, `Referrer-Policy: no-referrer` and `X-Frame-Options: DENY`. Files under `assets/`
//! (content-hashed names) are `immutable` for a year; `index.html` and other files are
//! `no-cache`. Unknown paths under the API prefixes answer a JSON 404, never the page.
//!
//! Building: run `npm ci && npm run build` in `ui/` before `cargo build`. Without `ui/dist` the
//! build still succeeds and the binary serves a short placeholder page (status 404) that points
//! to the API. Cargo does not notice a `ui/dist` that appears after the first build: touch this
//! file (or `cargo clean -p faststeer-server`) to embed it.

use axum::Router;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use franshub_http::{ApiError, Csp, SpaConfig, spa_router};

#[derive(rust_embed::RustEmbed)]
#[folder = "../../ui/dist"]
#[allow_missing = true]
struct Ui;

/// Text in `index.html` replaced with the per-response CSP nonce for `<style>` elements.
pub const NONCE_PLACEHOLDER: &str = "__CSP_NONCE__";

/// Path prefixes (without the leading `/`) that never fall back to the UI page.
pub const RESERVED: &[&str] = &["api/", "auth/", "cdp/", "playwright/", "mcp/", "r/"];

const NOT_BUILT: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"color-scheme\" content=\"dark light\"><title>FastSteer</title></head><body><h1>FastSteer</h1><p>This build of FastSteer does not include the web UI. The API is described at <a href=\"/api/openapi.json\">/api/openapi.json</a>.</p></body></html>";

/// The UI policy: [`Csp::strict`] plus `blob:` images (live-view frames).
pub fn ui_csp() -> Csp {
    let base = Csp::strict();
    base.clone().allow("img-src", "blob:").unwrap_or(base)
}

/// Whether the binary carries the UI.
pub fn embedded() -> bool {
    <Ui as rust_embed::RustEmbed>::get("index.html").is_some()
}

/// The UI router (merge it after the API routes).
pub fn router<S: Clone + Send + Sync + 'static>() -> Router<S> {
    spa_router::<Ui, S>(SpaConfig {
        base: "/".into(),
        csp: ui_csp(),
        immutable_prefix: "assets/".into(),
        nonce_placeholder: Some(NONCE_PLACEHOLDER.into()),
        reserved_prefixes: RESERVED.iter().map(|p| p.to_string()).collect(),
        not_built_html: NOT_BUILT.into(),
    })
}

/// The UI page that explains that sign-in (OIDC) is not configured and how to turn it on.
pub const SSO_NOT_CONFIGURED_PATH: &str = "/sso-not-configured";

fn sso_disabled() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "sso_disabled",
        "single sign-on is not configured",
    )
}

/// Whether the request loads a page in a browser (not a script or `fetch`).
fn wants_page(headers: &HeaderMap) -> bool {
    let value = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase()
    };
    value("sec-fetch-dest") == "document" || value(header::ACCEPT.as_str()).contains("text/html")
}

async fn login_disabled(headers: HeaderMap) -> Response {
    if wants_page(&headers) {
        Redirect::to(SSO_NOT_CONFIGURED_PATH).into_response()
    } else {
        sso_disabled().into_response()
    }
}

/// The `/auth/*` routes without OIDC: `404 sso_disabled`, as the platform answers, except that a
/// browser that loads `/auth/login` as a page (the UI sends people there to sign in) is
/// redirected to [`SSO_NOT_CONFIGURED_PATH`] instead of seeing the JSON error.
pub fn sso_disabled_router<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        .route("/auth/login", get(login_disabled))
        .route("/auth/callback", get(|| async { sso_disabled() }))
        .route("/auth/logout", post(|| async { sso_disabled() }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csp_is_strict_with_blob_images() {
        let v = ui_csp().build();
        assert!(v.contains("script-src 'self'"), "{v}");
        assert!(v.contains("img-src 'self' data: blob:"), "{v}");
        assert!(v.contains("connect-src 'self'"), "{v}");
        assert!(v.contains("frame-ancestors 'none'"), "{v}");
        assert!(
            !v.contains("unsafe-inline") && !v.contains("unsafe-eval"),
            "{v}"
        );
    }
}

//! The OpenAPI document (`faststeer openapi`, `GET /api/openapi.json`).

use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};

use crate::info::{
    ApiErrorBody, AuthInfo, CdpInfo, EgressInfo, Info, LimitsInfo, LiveViewInfo, PlaywrightInfo,
    PrepullInfo,
};

struct Bearer;

impl Modify for Bearer {
    fn modify(&self, doc: &mut utoipa::openapi::OpenApi) {
        let c = doc.components.get_or_insert_with(Default::default);
        c.add_security_scheme(
            "bearer",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .description(Some(
                        "A static token, a managed API token or an OIDC access token",
                    ))
                    .build(),
            ),
        );
    }
}

/// `GET /playwright`: Playwright `browserType.connect` endpoint.
#[utoipa::path(
    get,
    path = "/playwright",
    tag = "playwright",
    description = "WebSocket endpoint for Playwright's browserType.connect. Starts a fresh browser session for the connection and ends it when the connection closes. The Playwright version comes from the client's User-Agent. Team: X-FastSteer-Team header or team query parameter; ref: X-FastSteer-Ref or ref; labels: X-FastSteer-Label key=value (repeatable); max TTL: X-FastSteer-Max-Seconds. Refusals before the upgrade are text/plain bodies starting with `FastSteer:`.",
    responses(
        (status = 101, description = "Switching protocols: the connection is proxied to the browser"),
        (status = 400, description = "Not a WebSocket request, unreadable Playwright version, invalid header or launch options", body = String, content_type = "text/plain"),
        (status = 401, description = "No valid Authorization header", body = String, content_type = "text/plain"),
        (status = 403, description = "No sessions:create in the team, browser not allowed, exposeNetwork not allowed", body = String, content_type = "text/plain"),
        (status = 428, description = "Playwright version not supported; the body lists the supported versions", body = String, content_type = "text/plain"),
        (status = 429, description = "The team is at its session limit", body = String, content_type = "text/plain"),
        (status = 502, description = "The browser failed to start or refused the connection", body = String, content_type = "text/plain"),
        (status = 503, description = "Shutting down, no cluster capacity, or egress not enforced", body = String, content_type = "text/plain"),
    ),
    security(("bearer" = []))
)]
pub fn playwright_doc() {}

/// `GET /playwright/{minor}`: the same with the Playwright version in the path.
#[utoipa::path(
    get,
    path = "/playwright/{minor}",
    tag = "playwright",
    description = "As /playwright, with the Playwright version in the path; it must match the client's User-Agent when that names a Playwright version.",
    params(("minor" = String, Path, description = "Playwright major.minor, such as 1.65")),
    responses(
        (status = 101, description = "Switching protocols: the connection is proxied to the browser"),
        (status = 400, description = "Invalid version, or it differs from the User-Agent", body = String, content_type = "text/plain"),
        (status = 401, description = "No valid Authorization header", body = String, content_type = "text/plain"),
        (status = 428, description = "Playwright version not supported", body = String, content_type = "text/plain"),
    ),
    security(("bearer" = []))
)]
pub fn playwright_minor_doc() {}

/// The API description.
#[derive(OpenApi)]
#[openapi(
    info(title = "FastSteer", description = "Kubernetes-native browser session broker for Playwright tests and AI agents", license(name = "Apache-2.0")),
    paths(crate::info::get_info, playwright_doc, playwright_minor_doc),
    components(schemas(Info, PlaywrightInfo, CdpInfo, LiveViewInfo, EgressInfo, PrepullInfo, LimitsInfo, AuthInfo, ApiErrorBody)),
    modifiers(&Bearer),
    tags(
        (name = "info", description = "Installation features"),
        (name = "playwright", description = "Playwright connections"),
    )
)]
pub struct ApiDoc;

/// The document as pretty JSON with a trailing newline, with the crate version.
pub fn json() -> String {
    let mut doc = ApiDoc::openapi();
    doc.info.version = crate::VERSION.to_string();
    let mut s = doc.to_pretty_json().unwrap_or_default();
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_file_is_current() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../schemas/openapi.json");
        let committed = std::fs::read_to_string(path).unwrap_or_default();
        assert!(
            committed == json(),
            "schemas/openapi.json is stale: run `faststeer openapi --out schemas/openapi.json`"
        );
    }

    #[test]
    fn document_lists_routes() {
        let v: serde_json::Value = serde_json::from_str(&json()).unwrap();
        for p in ["/api/v1/info", "/playwright", "/playwright/{minor}"] {
            assert!(v["paths"].get(p).is_some(), "{p}");
        }
        assert_eq!(
            v["components"]["securitySchemes"]["bearer"]["scheme"],
            "bearer"
        );
    }
}

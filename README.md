# FastSteer

Kubernetes-native browser sessions for Playwright tests and AI agents: a fresh, governed browser pod per session inside your own cluster, with SSO, quotas, egress control and audit in the open edition.

- Playwright clients connect with `browserType.connect`; CDP clients (Puppeteer, `connectOverCDP`, browser-use, Playwright MCP) and MCP agents use CDP sessions.
- Teams with quotas, queues and lifetimes; per-team network policy with default-deny egress.
- A web interface with a live view, an audit trail, Prometheus metrics and a Grafana dashboard.
- One Helm chart.

Documentation: <https://faststeer.franshub.io/> (source in `docs/`, built with MkDocs Material: `mkdocs build --strict`).
The OpenAPI description is `schemas/openapi.json`; `docs/api.md` is generated from it with
`python3 docs/tools/gen_api_reference.py schemas/openapi.json > docs/api.md`.

To report a vulnerability, see `SECURITY.md`.

Status: in development.

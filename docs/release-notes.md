# Release notes

## 0.1.0

Published as `docker.io/franshub/faststeer:0.1.0` and `ghcr.io/frans-hub-io/faststeer:0.1.0`, and
`docker.io/franshub/faststeer-playwright-server` (mirrored to `ghcr.io/frans-hub-io/faststeer-playwright-server`) with
the tags `1.63.0-0.1.0`, `1.64.1-0.1.0` and `1.65.1-0.1.0`; every image for linux/amd64 and linux/arm64. Helm chart
`oci://ghcr.io/frans-hub-io/charts/faststeer` 0.1.0. The digests of the images and the chart are listed under
**Artifacts** in the [GitHub release](https://github.com/frans-hub-io/faststeer/releases/tag/v0.1.0).

The first release of FastSteer: a broker that gives Playwright tests and AI agents a fresh browser pod per session in
your own Kubernetes cluster, with teams, quotas, sign-in, egress control and an audit trail, installed with one Helm
chart.

- **Playwright and CDP clients.** Playwright connects with `browserType.connect` to Chromium, Firefox and WebKit, and
  the broker serves each configured minor version with its own images ([Playwright](playwright.md)). Puppeteer,
  `connectOverCDP`, browser-use and Playwright MCP use CDP sessions ([CDP and agents](clients.md)).
- **MCP server.** Agents create, list, inspect and end their own browser sessions through `/mcp`, with the same
  permissions, quotas and audit as the REST API ([MCP server](mcp.md)).
- **Teams and sign-in.** Session limits, queues, lifetimes, browsers and resources per team; OIDC, managed API tokens
  and static tokens with roles per team ([Teams and quotas](teams.md)).
- **Isolation.** Hardened session pods in a namespace of their own, default-deny egress per team that the broker
  verifies before it starts sessions, and admission policies that keep people and look-alike pods away from session
  pods ([Egress and CNIs](egress.md), [Security model](security-model.md)).
- **Warm pool and pre-pull.** Idle pods per image for fast starts, and a DaemonSet that keeps the browser images on
  every node ([Sizing](sizing.md)).
- **Observability.** A web interface with a live view, structured audit events, Prometheus metrics, a Grafana dashboard
  and OTLP export ([Live view](live-view.md), [Audit](audit.md), [Metrics and dashboard](metrics.md)).
- **Supply chain.** Images and chart are signed with Sigstore and carry SBOM and build provenance attestations; the
  chart's default values pin every image by digest, and Playwright server tags are never overwritten by a later
  release ([Releases and verification](releases.md)).

### Upgrading

This is the first release, so there is nothing to upgrade from. Start with [Getting started](getting-started.md) and
[Install](install.md); [Migration](migration.md) covers moving from Selenosis, Moon, Browserless and plain
`run-server`. [Upgrade](upgrade.md) describes how later releases are applied.

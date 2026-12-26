# Release notes

## 0.1.2

Published as `docker.io/franshub/faststeer:0.1.2` and `ghcr.io/frans-hub-io/faststeer:0.1.2`, and
`docker.io/franshub/faststeer-playwright-server` (mirrored to `ghcr.io/frans-hub-io/faststeer-playwright-server`) with
the tags `1.63.0-0.1.2`, `1.64.1-0.1.2` and `1.65.1-0.1.2`; every image for linux/amd64 and linux/arm64. Helm chart
`oci://ghcr.io/frans-hub-io/charts/faststeer` 0.1.2. The digests of the images and the chart are listed under
**Artifacts** in the [GitHub release](https://github.com/frans-hub-io/faststeer/releases/tag/v0.1.2).

Upgrade with `helm upgrade`; no values change.

- **New look of the web interface.** Colours, type, the product mark and icons follow the new FransHub design, in the
  dark and the light theme.
- **Phones.** The header is compact, the navigation opens in a drawer, and buttons are at least 44 px high.
- **Documentation.** The start page, [Teams and quotas](teams.md) and the README show the web interface.

## 0.1.1

Published as `docker.io/franshub/faststeer:0.1.1` and `ghcr.io/frans-hub-io/faststeer:0.1.1`, and
`docker.io/franshub/faststeer-playwright-server` (mirrored to `ghcr.io/frans-hub-io/faststeer-playwright-server`) with
the tags `1.63.0-0.1.1`, `1.64.1-0.1.1` and `1.65.1-0.1.1`; every image for linux/amd64 and linux/arm64. Helm chart
`oci://ghcr.io/frans-hub-io/charts/faststeer` 0.1.1. The digests of the images and the chart are listed under
**Artifacts** in the [GitHub release](https://github.com/frans-hub-io/faststeer/releases/tag/v0.1.1).

A bug-fix release of FastSteer 0.1.0. Upgrade with `helm upgrade`; no values change.

- **Static token changes take effect on upgrade.** Changing `tokens.static` (or an inline `postgres.url`) now rolls the
  broker, so a token you remove stops working when the rollout finishes. Secrets you manage yourself
  (`tokens.existingSecret`, `oidc.existingSecret`, `postgres.existingSecret`, `sessionSeal.existingSecret`) still need
  `kubectl rollout restart`; see [Rotate secrets](upgrade.md#rotate-secrets).
- **Reliable first navigation in CDP sessions.** The first page load in a new CDP session, as MCP `create_session`
  creates them, could fail with `net::ERR_NETWORK_CHANGED`. The browser now starts only after the pod's network has
  settled, which adds up to about two seconds to the start of a CDP session without a warm pool.
- **MCP.** `end_session` is marked destructive, and a session reads `ending` as soon as `end_session` (or
  `DELETE /api/v1/sessions/{id}`) has answered. Request bodies over 256 KiB get the JSON error `413 payload_too_large`.
- **Sessions keep `readyAt`** after they end, for Playwright sessions too.
- **Web interface without OIDC** shows a page that explains how to turn sign-in on, instead of a JSON error.
- **Documentation.** Getting started waits for the ended session, the chart notes use port 8080, and Releases and
  verification checks downloaded files with `sha256sum --ignore-missing -c` and points to the digests in the GitHub
  release.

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

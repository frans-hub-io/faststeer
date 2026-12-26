---
hide:
  - navigation
---

<div class="fs-hero" markdown>

# FastSteer documentation

FastSteer is a Kubernetes-native browser session broker for Playwright tests and AI agents, written in Rust. Each
session gets a fresh browser pod inside your own cluster, behind single sign-on, with team quotas, egress control and
an audit trail. Clients connect to one URL: Playwright with `browserType.connect`, Puppeteer and browser agents over
the Chrome DevTools Protocol, and agents that speak MCP through its MCP server. FastSteer is open source
(Apache-2.0) and installs with one Helm chart.

<div class="fs-hero__actions" markdown>
[Get started :material-arrow-right:](getting-started.md){ .md-button .md-button--primary }
[Concepts](concepts.md){ .md-button }
[API reference](api.md){ .md-button }
</div>

</div>

![FastSteer sessions: state, team, owner, browser and age of each browser session](assets/screens/sessions.webp)

## Why FastSteer

<div class="grid cards fs-cards" markdown>

-   :material-application-brackets-outline:{ .fs-card__icon } **A fresh browser per session**

    Every session runs in its own pod, started on demand or from a warm pool, and removed when the session ends.
    Nothing carries over between tests or agents.

-   :material-language-typescript:{ .fs-card__icon } **Playwright and CDP clients**

    Playwright clients keep `browserType.connect`, with one image per supported minor version. Puppeteer,
    `connectOverCDP`, browser-use and Playwright MCP use CDP sessions.

-   :material-robot-outline:{ .fs-card__icon } **Built for agents**

    An MCP server lets an agent create, inspect and end its own browser sessions with its own token, under the same
    quotas and audit as people.

-   :material-account-group-outline:{ .fs-card__icon } **Teams, quotas and sign-in**

    OIDC sign-in, API tokens and roles per team. Each team has session limits, queues and lifetimes.

-   :material-shield-lock-outline:{ .fs-card__icon } **Isolated by default**

    Session pods run without credentials, as non-root, in a namespace of their own, with default-deny egress per team.
    The broker proves the isolation before it starts a session.

-   :material-monitor-eye:{ .fs-card__icon } **Observable**

    A web interface with a live view of each session, an audit trail, Prometheus metrics and a Grafana dashboard.

</div>

## Start here

<div class="grid cards fs-cards" markdown>

-   :material-rocket-launch-outline:{ .fs-card__icon } **[Getting started](getting-started.md)**

    A trial in kind with the published chart, then what changes for a real cluster.

-   :material-sitemap-outline:{ .fs-card__icon } **[Concepts](concepts.md)**

    Sessions, teams, tokens, pods, the warm pool and live view.

-   :material-play-box-outline:{ .fs-card__icon } **[Playwright](playwright.md)**

    Connect Playwright tests, and how the broker matches client versions.

-   :material-connection:{ .fs-card__icon } **[CDP and agents](clients.md)**

    Puppeteer, `connectOverCDP`, browser-use and Playwright MCP.

-   :material-robot-outline:{ .fs-card__icon } **[MCP server](mcp.md)**

    Let an agent create and end its own sessions from VS Code, Claude Code or any MCP client.

-   :material-swap-horizontal:{ .fs-card__icon } **[Migration](migration.md)**

    Move from Selenosis, Moon, Browserless or plain `run-server`.

</div>

## Teams and security

<div class="grid cards fs-cards" markdown>

-   :material-account-group-outline:{ .fs-card__icon } **[Teams and quotas](teams.md)**

    Teams, roles, sign-in, tokens, limits and queues.

-   :material-wall:{ .fs-card__icon } **[Egress and CNIs](egress.md)**

    What session pods may reach, and how the broker verifies it.

-   :material-monitor-eye:{ .fs-card__icon } **[Live view](live-view.md)**

    Watch a running session in the web interface.

-   :material-shield-check-outline:{ .fs-card__icon } **[Security model](security-model.md)**

    The design principles and the settings that carry them.

</div>

## Reference

<div class="grid cards fs-cards" markdown>

-   :material-api:{ .fs-card__icon } **[API reference](api.md)**

    Every REST, WebSocket and MCP route, generated from the OpenAPI description.

-   :material-alert-circle-outline:{ .fs-card__icon } **[Error codes](errors.md)**

    The codes of refused requests and the end reasons of sessions.

-   :material-ruler:{ .fs-card__icon } **[Limits](limits.md)**

    Every input limit, its default and its setting.

-   :material-chart-line:{ .fs-card__icon } **[Metrics and dashboard](metrics.md)**

    Prometheus metrics and the Grafana dashboard.

</div>

## Operate

<div class="grid cards fs-cards" markdown>

-   :material-ship-wheel:{ .fs-card__icon } **[Install](install.md)**

    The Helm chart, the sessions namespace, the seal key and image digests.

-   :material-update:{ .fs-card__icon } **[Upgrade](upgrade.md)**

    Upgrades, Playwright versions and rollback.

-   :material-gauge:{ .fs-card__icon } **[Sizing](sizing.md)**

    Broker replicas, session resources and the warm pool.

-   :material-check-decagram-outline:{ .fs-card__icon } **[Releases and verification](releases.md)**

    Signed multi-arch images and chart, SBOMs and provenance.

-   :material-test-tube:{ .fs-card__icon } **[FastProof integration](fastproof.md)**

    Show in FastProof when a browser died under a test.

-   :material-text-box-outline:{ .fs-card__icon } **[Audit](audit.md)**

    The audit trail of sessions and settings.

</div>

## Conventions in these pages

- FastSteer 0.1 is the first release line; see the [release notes](release-notes.md). The chart is
  `oci://ghcr.io/frans-hub-io/charts/faststeer`, the images are `docker.io/franshub/faststeer` and
  `docker.io/franshub/faststeer-playwright-server`.
- The broker serves the API, WebSocket routes, MCP and the web interface on port 8080, and `/metrics`, `/healthz` and
  `/readyz` on port 9090. Examples read a token from the environment variable `FASTSTEER_TOKEN`.
- Example host names use `example.com`, example addresses `198.51.100.0/24` and `203.0.113.0/24`.
- Contact: [info@franshub.io](mailto:info@franshub.io). To report a vulnerability, see the
  [security policy](https://github.com/frans-hub-io/faststeer/blob/main/SECURITY.md).

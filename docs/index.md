# FastSteer documentation

FastSteer is a Kubernetes-native browser session broker for Playwright tests and AI agents. Each session gets a
fresh browser pod inside your own cluster, behind single sign-on, with team quotas, egress control and an audit trail.

Clients connect to one URL. A Playwright client connects with `browserType.connect`, and a Puppeteer, browser-use or
Playwright MCP client connects to a Chrome DevTools Protocol (CDP) session. The broker starts a pod, proxies the
connection, and removes the pod when the session ends.

## Start here

- [Getting started](getting-started.md): a trial in kind, and a first install in a real cluster.
- [Concepts](concepts.md): sessions, teams, tokens, pods, the warm pool and live view.
- [Playwright](playwright.md) and [CDP and agents](clients.md): connect your clients.
- [MCP](mcp.md): let an agent create and end sessions itself.

## Operate

- [Install](install.md), [Upgrade](upgrade.md) and [Sizing](sizing.md).
- [Teams and quotas](teams.md), [Egress and CNIs](egress.md) and [Security model](security-model.md).
- [Live view](live-view.md), [Audit](audit.md) and [Metrics and dashboard](metrics.md).
- [FastProof integration](fastproof.md).
- [Limits](limits.md).

## Reference

- [Migration](migration.md) from Selenosis, Moon, Browserless and plain `run-server`.
- [Error codes](errors.md) and the [API reference](api.md).

# FastSteer documentation

FastSteer is a Kubernetes-native browser session broker for Playwright tests and AI agents. Each session gets a
fresh browser pod inside your own cluster, behind single sign-on, with team quotas, egress control and an audit trail.

!!! note "Status"
    FastSteer is in development. This site is a skeleton; pages are filled in as the features land.

## Contents

- [Install](install.md): run the broker in a cluster with Helm.
- [Security model](security-model.md): what FastSteer protects and how.
- [Egress and pre-pull](egress.md): team network policies, Cilium FQDN rules and image pre-pulling.
- [CDP clients](clients.md): connect Puppeteer, Playwright, browser-use and Playwright MCP to a CDP session.

## Planned sections

- Concepts
- Playwright clients
- CDP clients and agents
- Teams and quotas
- Egress and network plugins
- Live view
- Audit and metrics
- Upgrading
- API reference

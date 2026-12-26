# FastSteer

Kubernetes-native browser sessions for Playwright tests and AI agents, written in Rust: a fresh, governed browser pod
per session inside your own cluster, with sign-in, quotas, egress control and audit.

- Playwright clients connect with `browserType.connect`; CDP clients (Puppeteer, `connectOverCDP`, browser-use,
  Playwright MCP) use CDP sessions.
- An MCP server at `/mcp` lets agents create, inspect and end their own browser sessions.
- Teams with quotas, queues and lifetimes; per-team network policy with default-deny egress that the broker verifies.
- A web interface with a live view, an audit trail, Prometheus metrics and a Grafana dashboard.
- One Helm chart; signed images for linux/amd64 and linux/arm64.

![FastSteer sessions: state, team, owner, browser and age of each browser session](docs/assets/screens/sessions.webp)

## Quick start

Requirements: Kubernetes 1.33 or newer with a CNI that enforces NetworkPolicy, and Helm 3.18 or newer.

```sh
helm install faststeer oci://ghcr.io/frans-hub-io/charts/faststeer --version 0.1.2 \
  --namespace faststeer --create-namespace --values values.yaml
```

A minimal `values.yaml`, with a token for CI (`<hex>` is the SHA-256 of the token):

```yaml
sessions:
  namespace: faststeer-sessions
  createNamespace: true
networkPolicy:
  sessions:
    clusterCIDRs: [198.51.100.0/24]
    serviceCIDRs: [203.0.113.0/24]
    nodeCIDRs: [192.0.2.0/24]
config:
  server:
    publicUrl: https://faststeer.example.com
    allowedHosts: [faststeer.example.com]
teams:
  - name: web
    maxSessions: 10
tokens:
  static:
    - "ci:admin:sha256:<hex>"
```

Put the pod, service and node ranges of your cluster in the three `CIDRs` lists. Then connect a Playwright client of
a supported minor version (`npm i playwright-core@1.65`):

```js
import { chromium } from 'playwright-core';

const browser = await chromium.connect('wss://faststeer.example.com/playwright', {
  headers: { Authorization: `Bearer ${process.env.FASTSTEER_TOKEN}` },
});
```

[Getting started](docs/getting-started.md) walks through a complete trial on kind, and [Install](docs/install.md)
covers the production settings.

## Images and chart

| | |
|---|---|
| Broker | `docker.io/franshub/faststeer:0.1.2`, mirrored to `ghcr.io/frans-hub-io/faststeer` |
| Playwright server | `docker.io/franshub/faststeer-playwright-server:<Playwright version>-0.1.2`, mirrored to `ghcr.io/frans-hub-io/faststeer-playwright-server` |
| Helm chart | `oci://ghcr.io/frans-hub-io/charts/faststeer` |

Images and chart are signed with Sigstore and carry SBOM and provenance attestations; see
[Releases and verification](docs/releases.md).

## Documentation

The documentation site is at <https://faststeer.franshub.io/>; its source is in `docs/` and builds with MkDocs Material
(`mkdocs build --strict`). The OpenAPI description is `schemas/openapi.json`; `docs/api.md` is generated from it with
`python3 docs/tools/gen_api_reference.py schemas/openapi.json > docs/api.md`.

| | |
|---|---|
| [Getting started](docs/getting-started.md) | A trial on kind, and what changes for a real cluster |
| [Clients](docs/playwright.md) | Playwright, [CDP and agents](docs/clients.md), the [MCP server](docs/mcp.md) |
| [Teams and security](docs/teams.md) | Teams, sign-in, egress, live view, audit, [security model](docs/security-model.md) |
| [Reference](docs/api.md) | API, error codes, limits, metrics |
| [Operations](docs/install.md) | Install, upgrade, sizing, releases, migration |
| [Release notes](docs/release-notes.md) | What changed in each release; details in [CHANGELOG.md](CHANGELOG.md) |

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md). Please do not open public issues for security problems.

## Contact

[info@franshub.io](mailto:info@franshub.io)

## License

FastSteer is licensed under the [Apache License 2.0](LICENSE).

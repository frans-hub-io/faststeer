# Changelog

All notable changes to FastSteer are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Until 1.0, the REST API, the MCP tools and the chart values
may change between minor versions; the release notes say how.

## [Unreleased]

Read [Upgrade](https://faststeer.franshub.io/upgrade/) first: some chart defaults are stricter.

### Added

- `config.limits.messageMemoryBytes`: one limit for the memory of all messages a broker replica holds (CDP commands,
  live view frames, `/json` answers), shared fairly between teams and sessions. The chart derives it from the broker's
  memory limit (192 MiB for 512Mi) and refuses a value that does not fit. A message that finds no room within 30
  seconds closes its connection with 1013.
- `service.externalTrafficPolicy` for Services of type `NodePort` and `LoadBalancer`.
- The egress probe also tries `168.63.129.16` (Azure platform address), and it logs a warning when sessions reach the
  kubelet of their node or the broker pod.
- A weekly workflow opens an issue when the default browser images have newer builds.
- **API token limits.** `limits.tokensPerCreator` (100), `limits.tokensTotal` (5000), and the create limit that
  sessions have, for a creator together with its tokens. New error code `token_limit`. Revoked and expired tokens over
  these numbers are deleted after a day.
- **`platform.tokenMaxDays`** (365) sets the longest lifetime of API tokens.
- **Web interface.** A sign-in that failed shows the reason and a button to try again.

### Changed

- **Ingress and HTTPRoute need `config.server.trustedProxies`.** The chart stops with a message when `ingress.enabled`
  or `httpRoute.enabled` is set and the list is empty. `security.requireTrustedProxies: false` accepts an empty list.
- **Limits of failed credentials.** Requests with a valid credential never count as failures, however many wait at
  once. A credential that was used at an address in the last 25 hours, or given to it, keeps working there when others
  use up the limit of the address. The limit holds on every route that looks a credential up. There is no limit per
  session id any more.
- **API tokens per role.** `user` lists and revokes its own API tokens, `lead` those of the team. New permission
  `tokens:manage`; a role of your own that lists `tokens:read` and `tokens:write` needs it to cover the team. A person
  and a static token with the same name have tokens of their own.
- **User names belong to one identity.** With OIDC a user name belongs to the identity that signed in with it first.
  `faststeer release-user <name>` ends the sign-ins and browser sessions of the name, revokes its API tokens and gives
  it free (`--same-person` keeps the tokens and sessions); `oidc.bindIdentity` and `oidc.pairwiseSubjects` are for
  providers that need them.
- **Chart.** `tokens.static` takes `sha256:` hashes only. With `service.type` `NodePort` or `LoadBalancer` the metrics
  port is on the Service `<fullname>-metrics` inside the cluster. An inline `postgres.url` no longer rolls the broker
  by itself.
- Answers of browsers pass through the broker piece by piece instead of being held whole, so large screenshots, PDFs
  and traces cost it no memory. Their size limit stays `config.cdp.maxBrowserMessageBytes`.
- `security.admissionPolicy.enabled` is `true` by default, so the policies are also rendered by `helm template`. With
  `auto` the render fails when Helm cannot see the API.
- The denied ranges always have `168.63.129.16/32`, `::/96`, `::ffff:0:0:0/96` and `fec0::/10`; an `allow` rule still
  reaches them.
- A chart value of a protection that is missing or empty counts as its default, also with `--reuse-values`, and one that
  is neither `true` nor `false` stops the render.
- `server.trustedProxies` refuses a range of every address.
- The kernel buffers of client and session pod connections have a limit in both directions.
- `networkPolicy.sessions.ipv6: true` needs an IPv6 range in `nodeCIDRs`. The install notes ask for the cluster ranges
  when none is set.
- `/json` answers have a fixed set of fields, statuses and content types. A list has at most 1 MiB and 1 024 entries,
  and a session has one such request at a time.
- The content security policy of API answers also forbids forms and a base address.
- The live view accepts only JPEG frames of a plausible size and attaches to one tab at a time.
- The session seal covers all fields that decide about the owner, the lifetimes and the identity of a session.
  Replicas of 0.1.2 and of this version accept each other's pods.
- The end message of a session no longer repeats text that the browser container wrote.

### Documentation

- **Documentation.** API tokens when somebody leaves, user names, failed credentials, and the signature check before
  taking digests.
- DNS as a way out of `internet: false`, browsers without their own sandbox and sandboxed runtimes for untrusted
  pages, keeping browser images current, broker memory and large answers, and what the egress probe does not try.

### Security

- TLS uses rustls 0.23.49 with aws-lc-rs. TLS 1.3 connections prefer the hybrid post-quantum key exchange X25519MLKEM768 when the
  other side supports it, and a classical one otherwise.
- A pending sign-in is an encrypted cookie in the browser instead of an entry in the store, and each one is used once. Token requests
  to the identity provider wait for a turn, and a client has only a part of the turns. Behind a proxy, set `server.trustedProxies`, so
  that clients are told apart. During a rolling update a sign-in that began on a new replica and comes back to an old one has to
  start again.

## [0.1.2] - 2026-12-26

Upgrade with `helm upgrade`; no values change.

### Changed

- The web interface follows the new FransHub design and has a compact header and a navigation drawer on phones.

## [0.1.1] - 2026-12-19

Fixes from following 0.1.0 as a new user. Upgrade with `helm upgrade`; no values change.

### Fixed

- A change to `tokens.static` (or to an inline `postgres.url`) now rolls the broker on `helm upgrade`, so a removed
  static token stops working when the rollout finishes. Before, the broker kept the tokens it had read at start until
  it was restarted. Secrets you manage yourself (`tokens.existingSecret` and the other `existingSecret` values) still
  need `kubectl rollout restart`, as the new section
  [Rotate secrets](https://faststeer.franshub.io/upgrade/#rotate-secrets) explains.
- The first navigation in a new CDP session (as MCP `create_session` creates them) could fail with
  `net::ERR_NETWORK_CHANGED`. The browser started while the pod's network was still settling: the kernel finishes
  duplicate address detection on the pod's IPv6 link-local address a second or two after the pod starts, and Chromium
  reports such an address change to the requests in flight. The init container of a CDP pod now waits until no address
  is tentative and the addresses and links have stayed the same for half a second (at most 10 seconds) before the
  browser starts. The chart's admission policy allows the new arguments of that init container.
- `end_session` (MCP) and `DELETE /api/v1/sessions/{id}` answer once the end is recorded, so the session reads
  `ending` right after, not `ready`, until its pod is gone and it reads `ended`.
- `end_session` carries `destructiveHint: true` (and `idempotentHint: true`), so MCP clients that confirm destructive
  calls ask before it.
- A request body over 256 KiB on `/mcp` gets the documented JSON error `413 payload_too_large` with `details.limit`,
  instead of a plain-text answer.
- Sessions keep their `readyAt` once they end. Ended Playwright sessions showed `readyAt: null`, because the pod of an
  ending session is no longer Ready.
- Without OIDC the web interface (and a `viewUrl`) shows a page that explains that sign-in is not configured and how
  to turn it on, instead of the raw JSON `sso_disabled`. Scripts that call `/auth/login` still get the JSON error.

### Documentation

- Getting started waits for the session to be listed as ended instead of printing `null`, and waits a moment for the
  port-forward before the first request.
- The chart's notes use the same local port as Getting started (`8080`).
- Releases and verification checks the downloaded files with `sha256sum --ignore-missing -c` after verifying the
  signature of `SHA256SUMS`, and says that the digests are listed in the GitHub release.

## [0.1.0] - 2026-12-19

First release of FastSteer, a Kubernetes-native browser session broker for Playwright tests and AI agents.

### Sessions and clients

- One fresh browser pod per session in a namespace of its own, created on demand or claimed from a warm pool
  (`config.defaults.warmPool`), and removed when the session ends.
- Playwright sessions on `/playwright` for `browserType.connect`, with Chromium, Firefox and WebKit; the broker picks
  the pod by the client's minor version and answers `428` with the supported versions for any other.
- CDP sessions for Puppeteer, `connectOverCDP`, browser-use and Playwright MCP: explicit (`POST /api/v1/sessions`)
  with a session token that also works in the URL path, or implicit on `/cdp`.
- An MCP server at `/mcp` (Streamable HTTP, stateless) with the tools `list_browsers`, `create_session`,
  `list_sessions`, `get_session` and `end_session`, authorised exactly like the REST API.
- Session lifetimes (idle and maximum), `ref` and labels, `GET /r/{ref}`, and end reasons on every session.

### Teams, access and isolation

- Teams with session limits, queues, lifetimes, allowed browsers and kinds, resources and egress rules.
- Sign-in with OIDC, managed API tokens, static tokens and roles per team (`viewer`, `user`, `lead`, `admin`, and
  your own).
- Default-deny egress per team with NetworkPolicy (and Cilium policies when enabled); the broker verifies with a probe
  pod that a session cannot reach the cluster before it starts sessions.
- Hardened session pods (non-root, no service account token, read-only root file system, size-limited volumes),
  sealed by a key only the broker holds, and admission policies against look-alike pods and `exec`, `attach`,
  `port-forward` and ephemeral containers on session pods.
- Limits on every input, and failed sign-in and token checks limited per client address.

### Web interface and observability

- A web interface with sessions and their events, a live view, teams and API tokens.
- Structured audit events, Prometheus metrics, a Grafana dashboard, and OTLP export.
- Optional reporting of browser failures to FastProof.

### Deployment

- One Helm chart for Kubernetes 1.33 and newer, with Gateway API `HTTPRoute` or Ingress, a pre-pull DaemonSet, and a
  PodDisruptionBudget for more than one replica. Broker replicas share session state through the Kubernetes API;
  managed tokens and sign-in sessions are kept in Kubernetes Secrets (the default) or PostgreSQL.
- Images for linux/amd64 and linux/arm64: the broker, and a Playwright server image per supported Playwright version
  (1.63.0, 1.64.1 and 1.65.1), tagged `<Playwright version>-<FastSteer version>` so that a later release never
  replaces them.
- Signed images and chart (Sigstore keyless), SBOM and build provenance attestations, and default chart values that
  pin every image by digest.
- Tested in CI on kind with Kubernetes 1.35, 1.36 and 1.37, with Cilium, Calico and kindnet, and under Kyverno with
  Pod Security `restricted`.

[Unreleased]: https://github.com/frans-hub-io/faststeer/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/frans-hub-io/faststeer/releases/tag/v0.1.2
[0.1.1]: https://github.com/frans-hub-io/faststeer/releases/tag/v0.1.1
[0.1.0]: https://github.com/frans-hub-io/faststeer/releases/tag/v0.1.0

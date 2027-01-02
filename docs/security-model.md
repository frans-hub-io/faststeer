# Security model

FastSteer runs browsers that open arbitrary pages for people and agents. The design follows a few general principles.
This page states them and points to the settings that carry them. To report a vulnerability, see `SECURITY.md` in the
repository.

## Principles

- **Authenticate every path.** Every API, WebSocket and MCP route that reads or changes something needs a credential.
  Open are the sign-in routes, the files of the web interface, the API description, and the versions in `/api/v1/info`. A session is usable only by its
  owner and by the holder of its session token.
- **One session, one pod.** Each session has its own short-lived pod, which is deleted when the session ends.
- **Least privilege for pods.** Session pods run without credentials, with a restricted security context, and with
  only the network access their team is granted.
- **The network is the boundary.** Egress is denied by default and opened by policy, not by looking at URLs.
- **Narrow what the broker can create.** The broker is the only component that creates session pods, and the chart
  limits it to the session pod shape.
- **Keep secrets out of records.** Tokens do not reach logs, traces, metrics or error bodies.
- **Limit every input.** Sizes, counts, rates and lifetimes have limits; see [Limits](limits.md).
- **Leave a record.** Security-relevant actions are audited; see [Audit](audit.md).

## Identity and access

- Callers authenticate with static tokens, OIDC bearer tokens, the OIDC sign-in of the web interface, or managed API
  tokens. Roles and team scopes decide who creates, reads, ends and watches sessions. See
  [Teams and quotas](teams.md).
- Every explicit session has its own random token. It is shown once, stored only as a hash and valid for that session
  only. Rotating it invalidates the old one.
- Failed session-token attempts are rate limited, and every failure answers the same way, so a response never tells
  a caller whether a session exists.
- Failed sign-in cookie and API token checks are rate limited per client address, before the credential is looked up in
  the store. A credential that is in use at an address keeps working there when others use up the limit; see
  [Limits](limits.md#failed-credentials).
- A user name of the identity provider belongs to the identity that signed in with it first; see
  [User names](teams.md#user-names).
- Browser WebSocket routes accept the `Authorization` header only. Requests are checked against the allowed hosts
  and origins.
- Prefer OIDC with team scopes for people, and keep static tokens for bootstrap and CI.

## Session isolation

A session pod runs as a non-root user with the runtime's default seccomp profile, all capabilities dropped, a
read-only root file system, size-limited temporary volumes, no service account token, no host namespaces and fixed
requests and limits. Its network policy admits connections only from the broker's pods, and the DevTools port
answers only a broker that proves it holds the installation's signing key.

Browsers run without their own sandbox (`--no-sandbox`), because it needs rights that the restricted pod does not
have. The pod is the sandbox: a page that breaks out of the browser's renderer has the rights of the browser process in
this pod, and the kernel of the node is the next boundary. For sessions that open untrusted pages, give the team a
sandboxed runtime such as gVisor or Kata Containers with `runtimeClassName` (see [Teams and quotas](teams.md)), and
keep the [browser images](#supply-chain) current.

The chart renders four layers around that shape:

1. **Admission policy.** A `ValidatingAdmissionPolicy` applies to the broker's service account and admits only pods
   that have the session shape. Control it with `security.admissionPolicy.enabled` (on by
   default; `auto` fails the render when Helm cannot see that the cluster serves the API) and
   `security.admissionPolicy.validationActions`. Images outside the configured lists are refused;
   `security.admissionPolicy.extraImages` adds more.
2. **A separate sessions namespace.** Sessions run in a namespace with Pod Security `restricted`
   (`sessions.namespace`, `sessions.createNamespace`). The chart refuses the shared layout unless
   `security.requireSeparateSessionsNamespace` is `false`.
3. **A session seal.** The broker marks the pods it creates with a signature made under a key only the broker holds,
   and recognises only marked pods as sessions. The signature covers the owner, the team, the lifetimes and everything
   else that identifies the session. See [Install](install.md#session-seal-key).
4. **Guards against look-alikes and side doors.** Further admission policies keep everyone but the broker from
   creating session-like pods, keep everyone but the configured controllers and deployers from creating pods or
   workloads that pass for the broker, and refuse `exec`, `attach`, `port-forward`, the pod proxy and ephemeral
   containers on session pods. See [Install](install.md#who-may-change-the-brokers-namespace).

The broker's Kubernetes permissions are namespaced Roles; see [Egress and CNIs](egress.md#permissions).

### DevTools port

Chrome listens for DevTools on the pod's loopback address only. A forwarder in front of it answers every connection
with a fresh random challenge and relays to Chrome only after an answer signed for this pod and this challenge with the
installation's signing key. The broker derives that key from the session seal key, so every replica holds it, and
session pods carry only the public key and their own UID. A recorded answer is worthless on another connection or for
another pod. Connections that do not answer within two seconds are closed, and when too many wait at once the oldest
is closed first, so that idle connections cannot lock the broker out.

The connection between broker and pod is not encrypted. Someone who can read or redirect pod traffic on a node can
read the browser's traffic, so the node boundary under [Trust boundary](#trust-boundary) applies.

### Trust boundary

Kubernetes rights in the two namespaces count as FastSteer rights:

- **Release namespace.** Creating workloads or reading Secrets there is FastSteer administration: it gives the
  broker's service account and the seal key. The look-alike guard narrows the first, but only RBAC closes both.
- **Sessions namespace.** Reading pods there reveals session metadata, but no credential: session pods carry only
  public values. `exec`, `port-forward` and similar rights are refused by policy except for break-glass identities.
- **Nodes.** Anyone with root on a node where a session runs can read that browser's memory and traffic. Keep nodes
  for trusted workloads, or give sessions dedicated nodes (`config.sessions.nodeSelector` and `tolerations`, or per team).

## Network and egress

Session pods get DNS and the egress their team is granted, nothing else. DNS itself can carry small amounts of data out;
see [DNS](egress.md#dns). The chart renders a NetworkPolicy per team
that allows the public internet minus private, link-local, metadata, multicast and similar ranges (IPv4 and IPv6),
plus the team's own allow-list. With `egress.verify: required` (the default) the broker proves at start and
periodically that the policy is enforced, and refuses new sessions otherwise. See [Egress and CNIs](egress.md).

## Policy on client commands

For CDP sessions the broker reads each command and refuses navigations to schemes other than `http`, `https` and
`about:blank`, restricts file and download paths and proxy settings, and audits navigations. It is a guard against
mistakes and a source for the audit log, in addition to the network policy.

## Supply chain

Pin images by digest: set `image.digest`, give every browser image an `@sha256:` suffix and set
`security.requireImageDigests: true` (the chart's `values-release.yaml` does). The published chart names the broker and the
Playwright server image by digest.

Browsers get security fixes every few weeks, and a pinned image does not change by itself. A weekly job
in the repository reports newer builds of the default images, and a chart release brings them. Between releases, set
`config.cdp.image` and the `image` of each Playwright version to a newer build with its digest; a Playwright patch release needs the matching `serverImage`.

## Operator checklist

1. Use a separate sessions namespace with Pod Security `restricted`, and leave the admission policies on. List your
   deployers in `security.admissionPolicy.lookalikePods.brokerDeployers`, and give workload rights in the release
   namespace only to them.
2. Use a CNI that enforces NetworkPolicy, keep `egress.verify: required`, and list the cluster, service and node
   ranges.
3. Restrict `networkPolicy.broker.ingressFrom` to your ingress namespaces and set `config.server.trustedProxies`.
4. Pin images by digest.
5. Keep session tokens out of access logs in front of the broker; see [CDP and agents](clients.md#keep-tokens-out-of-logs).
6. Prefer OIDC; rotate static tokens, and restart the broker after you change a Secret you manage yourself
   ([Rotate secrets](upgrade.md#rotate-secrets)).
7. Give each team the narrowest egress allow-list that works.
8. Send audit and application logs to a store with the access control you use for other security events.

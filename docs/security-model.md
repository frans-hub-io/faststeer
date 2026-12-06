# Security model

FastSteer runs browsers that open arbitrary pages for people and agents. The design assumes that a page, a client
holding a session token and, in the worst case, a browser process can all be hostile. The boundaries below are listed
from the strongest to the weakest. Read [what the CDP filter does not cover](#what-the-cdp-filter-does-and-does-not-do)
before you rely on it.

## Goals

- A session is reachable only by its owner and by the holder of its session token.
- A browser pod holds no credentials and cannot reach your cluster, your nodes or the cloud metadata service.
- The broker, the only component that creates pods, can create nothing but the hardened session pod.
- Secrets and tokens do not reach logs, traces, metrics or error bodies.

## Identity and access

- Callers authenticate with static tokens, OIDC bearer tokens, the OIDC browser sign-in or managed API tokens.
  Roles and team scopes decide who creates, reads, ends and watches sessions.
- Every session has its own 256-bit token. It is shown once, stored only as a SHA-256 hash and compared in constant
  time. It is valid for that session only, and rotating it invalidates the old one.
- Failed session-token attempts are rate limited per client address and per session, and every failure answers with the
  same `401`, so a caller cannot tell a missing session from a wrong token.
- Keep `tokens.static` for bootstrap and CI. Prefer OIDC with team scopes for people.

## Session isolation

Each session is one pod: non-root, `RuntimeDefault` seccomp, no service account token, all capabilities dropped,
read-only root file system, `emptyDir` volumes only, and ingress only from the broker pods.

Because the broker creates these pods, a compromised broker is the largest single risk. The chart narrows it in
three ways.

1. **Admission policy.** On Kubernetes 1.30 or newer the chart renders a `ValidatingAdmissionPolicy` and its binding.
   It applies to the broker service account only and admits a pod in the sessions namespace only if it has the
   session shape: the labels of this installation, the session service account, no service account token, no host
   namespaces or host ports, only `emptyDir` volumes, non-root with `RuntimeDefault` seccomp, no privileged
   containers, every capability dropped, a read-only root file system, no `Secret` or `ConfigMap` environment, and an
   image from the configured lists. Switch it with `security.admissionPolicy.enabled` (`auto` renders it when the
   API is served). Start with `security.admissionPolicy.validationActions: [Warn, Audit]` if you add mutating
   webhooks, such as sidecar injectors, that change session pods. List extra images in
   `security.admissionPolicy.extraImages`.
2. **Separate sessions namespace.** The default layout runs sessions in the release namespace so that
   `helm install` needs no extra rights. Use a separate namespace in production: set `sessions.namespace` and
   `sessions.createNamespace` (or create the namespace yourself and label it
   `pod-security.kubernetes.io/enforce=restricted`). `deploy/helm/faststeer/ci/separate-namespace-values.yaml` is the
   reference layout. Set `security.requireSeparateSessionsNamespace: true` to make the chart refuse the default.
3. **Secrets.** With `config.platform.store: kube` the broker keeps tokens and pending sign-ins as Secrets in the
   release namespace. Kubernetes RBAC cannot narrow this much: `create` cannot be limited with `resourceNames`
   because the names do not exist yet, and `get`, `list` and `update` cannot be limited by label. What the chart does:
   the admission policy (`security.admissionPolicy.secrets`) lets the broker write and delete only Secrets that
   carry the FastSteer store labels, so it cannot overwrite or delete other Secrets such as Helm releases. Reading
   is not restricted, so release FastSteer into a namespace of its own, or use `config.platform.store: postgres`
   and keep the namespace free of other Secrets.

4. **Session seal.** The broker signs each session pod it creates with an HMAC annotation
   (`faststeer.franshub.io/seal`) under a key that only broker pods hold, and ignores pods whose seal does not match.
   Somebody who can create pods in the sessions namespace therefore cannot pass a pod off as a session. The key is a
   Secret of at least 32 random bytes, mounted into the broker only, as a file named by
   `FASTSTEER_SESSION_SEAL_KEY_FILE`. By default the chart generates it once (`<fullname>-seal`) and reuses it on
   upgrades through a Helm `lookup`. Where `lookup` is unavailable (`helm template`, GitOps renderers), create the
   Secret yourself and set `sessionSeal.existingSecret` (and `sessionSeal.key` if its key is not `seal-key`). All
   replicas share one key. Sessions created before a key was set carry no seal, are ignored and run until their
   deadline. Changing the key does the same to running sessions, so rotate it in a quiet period.

Pin images by digest. Set `image.digest`, give every `serverImage` and `image` an `@sha256:` suffix, and set
`security.requireImageDigests: true` (the `values-release.yaml` file in the chart does) so that the chart refuses a
tag-only image.

## Network and egress

Egress is the boundary that holds when everything else fails. A page can run script, a client can drive the browser
through the Chrome DevTools Protocol, and neither can be fully constrained from inside the browser. The chart renders
a NetworkPolicy per team that allows DNS and the public internet minus the denied ranges, plus the team's own
allow-list. See [Egress and pre-pull](egress.md) for the ranges, IPv6, Cilium and verification.

- Keep `egress.verify: required`. The broker then refuses sessions while its probe pod can reach the Kubernetes
  API Service or the metadata address.
- List your pod, service and node ranges in `clusterCIDRs`, `serviceCIDRs` and `nodeCIDRs`. Node addresses that are
  public, and the kubelet port on them, stay reachable until you list them.
- Per-team verification: the broker probes under every team's own policy, so one team with a wide allow rule is
  refused without stopping the others. See [Egress and pre-pull](egress.md).
- Behind an ingress or gateway, set `config.server.trustedProxies` to the CIDRs of those proxies. Without it the
  broker sees the proxy as the client of every request, so all callers share one failure limit and one sign-in limit,
  and one caller can lock out the rest. With it the broker takes the client address from the forwarded header, but only
  from those proxies.
- Playwright `exposeNetwork` is off by default (`config.playwright.allowExposeNetwork: false`). When a team turns it
  on, the browser can reach whatever the client's machine can reach, through the client, and that path does not go
  through the team's egress policy. Enable it per team only, and narrow what a client may ask for with
  `exposeNetworkPatterns` (in `config.defaults` or in a team).
- The broker API and metrics ports are NetworkPolicy-protected too. Name your ingress or gateway namespaces in
  `networkPolicy.broker.ingressFrom`; with Cilium and its ingress or Gateway API, use
  `networkPolicy.broker.fromEntities: [ingress]`. Metrics are open only to the namespace in
  `networkPolicy.broker.metricsFrom`, by default `monitoring`.

## What the CDP filter does and does not do

For CDP sessions the broker reads every message between client and browser. It rejects navigations to schemes such
as `file:`, `chrome:` and `devtools:`, restricts file access commands, and audits the navigations clients request.

The filter checks what the **client asks the browser to do**. It does not, and cannot, check what the page does:

- Navigations that page script starts (links, redirects, `window.open`, `fetch`, form posts, workers) are made by the
  browser itself and are not seen as client commands.
- A client that can evaluate script in a page controls anything the page can reach.
- The filter limits navigations the browser is asked to make. It does not limit page script or `Runtime.evaluate`,
  which can start requests the filter never sees.
- Anything reachable from inside the pod, including addresses on the pod's own loopback, is outside the reach of a
  NetworkPolicy.

So treat the filter as a guard against mistakes and as an audit source, not as a security boundary. The browser pod must
hold nothing worth stealing, and egress policy decides what it can reach. Do not run a session with a token you would
not hand to someone with a shell in that pod.

## Logging and redaction

- The path form of the session token (`/cdp/{id}/t/{token}/...`) exists for clients that cannot set headers, such as
  browser-use. The broker logs route templates (`/cdp/:id/t/:token/...`), never the raw path, and keeps ids, tokens and
  URLs out of metric labels and error bodies.
- The components in front of the broker are not under the broker's control. Remove the path from ingress and proxy
  access logs, or mask the token segment, or use the header form of the URL. For nginx-based controllers, for example:

```nginx
map $request_uri $faststeer_uri {
  ~^(?<head>/cdp/[^/]+/t/)[^/?]+(?<tail>.*)$ "${head}masked${tail}";
  default $request_uri;
}
```

  and log `$faststeer_uri` instead of `$request_uri`. Do the same for WAF logs, tracing exporters of the proxy and any
  service mesh access log.
- Do not set the broker's log level to `trace` in production, and do not forward debug logs of the browser pods.
- The path form puts the token in the URL, so any access log that records the path records the token. Treat ingress,
  gateway, WAF and mesh access logs as holding secrets until you have masked that segment, and prefer the header form
  where the client allows it.
- Rotate a session token (`POST /api/v1/sessions/{id}/token`) if a URL with a token was logged.
- Keep audit and application logs in a store with the access control you use for other security events. Audit
  events record origins by default, and paths only if you set `config.cdp.navigationAudit: path`.

## Audit

Session creation, token rotation, navigation, file access attempts, end reasons and egress verification results are
audited as structured events. Choose how much of a URL a navigation event keeps with `config.cdp.navigationAudit`:
`off`, `origin` (default) or `path`.

## Operator checklist

1. Use a separate sessions namespace with Pod Security `restricted`, and leave `security.admissionPolicy.enabled` on.
2. Install into a CNI that enforces NetworkPolicy, keep `egress.verify: required`, and list the cluster, service and
   node CIDRs, with IPv6 ranges if the cluster has them.
3. Restrict `networkPolicy.broker.ingressFrom` to your ingress namespaces.
4. Pin images by digest and set `security.requireImageDigests: true`.
5. Mask or drop the session token from every access log in front of the broker, and set
   `config.server.trustedProxies` to your ingress ranges.
6. Prefer OIDC; keep static tokens out of day-to-day use and rotate them.
7. Give each team the narrowest egress allow-list that works, and review FQDN wildcards.

## Reporting a vulnerability

Report vulnerabilities privately; see `SECURITY.md` in the repository for the address and the process.

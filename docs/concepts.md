# Concepts

## Sessions

A session is one browser in one pod, owned by one caller. There are two kinds.

| Kind | How it is created | Ends when |
|---|---|---|
| `playwright` | Implicitly, when a Playwright client connects to `/playwright`. | The client disconnects, or the maximum lifetime passes. |
| `cdp` | Explicitly with `POST /api/v1/sessions` or the MCP `create_session` tool, or implicitly by a WebSocket connection to `/cdp`. | Someone ends it, or its idle or maximum lifetime passes. An implicit CDP session ends with its connection. |

A session moves through `queued`, `starting`, `ready`, `ending` and `ended`. A request that finds its team at the
session limit waits in a queue (see [Teams and quotas](teams.md)). When a session ends it carries an end reason such
as `client_closed`, `idle_timeout`, `max_ttl`, `crashed`, `oom_killed` or `queue_timeout`. The reason is on the session,
in the [audit](audit.md) events and in the `faststeer_sessions_ended_total` metric.

Every session has a lifetime. The idle lifetime counts the time without any client connected; the maximum lifetime
counts from creation. A client can ask for shorter values, never for longer ones than its team allows.

A client may attach a `ref` (up to 64 characters) and a few labels to a session. `GET /r/{ref}` redirects to the newest
session with that ref, which is handy for linking a CI job to its browser.

## Teams

A team is a named group with its own session limit, queue, lifetimes, allowed browsers and kinds, resources and
egress rules. Every session belongs to one team. People and tokens get roles per team. See
[Teams and quotas](teams.md).

## Tokens

There are three kinds of credentials.

- **API credentials** identify a caller: a static token, a managed API token, an OIDC access token, or the browser
  sign-in. They create sessions and read what their role allows.
- **Session tokens** (`fss_...`) belong to one explicit CDP session. The holder can use that session's DevTools
  endpoints and read it, and nothing else. The token is shown when the session is created, and
  `POST /api/v1/sessions/{id}/token` replaces it; the old one stops working at once.
- **Header authentication** applies to the WebSocket routes `/playwright` and `/cdp`. They accept the `Authorization`
  header only, never a cookie.

A session token goes in the `X-FastSteer-Session-Token` header, in `Authorization: Bearer fss_...`, or in the URL
path as `/cdp/{id}/t/{token}/...` for tools that cannot set headers.

## Pods

Each session runs in its own pod in the sessions namespace. The pod is created by the broker with a fixed hardened
shape: non-root, no service account token, a read-only root file system, size-limited temporary volumes, requests and
limits, and a network policy for its team. Pods are not reused between sessions. See
[Security model](security-model.md).

## Warm pool

Starting a browser pod takes seconds. A warm pool keeps a number of idle pods ready per image, so the next matching
session claims one instead of waiting. Configure it by image key under `config.defaults.warmPool`:

```yaml
config:
  defaults:
    warmPool:
      playwright-1.65: 2
      cdp-chromium: 1
```

A warm pod carries no team and no credentials, and it has no network access except DNS until a session claims it.
A pool costs the requests of its pods all the time; see [Sizing](sizing.md). The metric
`faststeer_session_start_seconds` has a `warm` label, so you can see the effect.

## Live view

The web interface can show what a session's browser is doing, as a stream of screenshots, to the owner and to team
members who may watch. See [Live view](live-view.md).

## The pieces of a deployment

- The **broker** (`faststeer`, one or more replicas) serves the API, the web interface and the WebSocket proxies.
  Replicas share state through the Kubernetes API, so you can run several behind one Service.
- **Session pods** run the browsers.
- A **pre-pull DaemonSet** keeps the browser images on every node so that sessions do not wait for image pulls.
- **NetworkPolicies** (and Cilium policies if enabled) are rendered per team from your values.

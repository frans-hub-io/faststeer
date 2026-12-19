---
hide:
  - navigation
---

# API reference

Generated from `schemas/openapi.json` (OpenAPI 3.1, version 0.1.1). A running broker serves the same description at `/api/openapi.json` and an interactive viewer at `/api/docs`.

Errors share one body, [ApiErrorBody](#apierrorbody). The [error codes](errors.md) page lists the codes.

## Authentication

- `bearer`: `Authorization: Bearer`. A static token, a managed API token or an OIDC access token.
- `sessionToken`: header `x-faststeer-session-token`. The session token (fss_...) of one session; also accepted as Authorization: Bearer or in the path /cdp/{id}/t/{token}/.

## Endpoints

### `GET /api/v1/audit`

Audit query (audit:read). It needs the PostgreSQL platform store, which this version does not offer: every authenticated request answers 404 not_found, and Info.auth.auditQuery is false. Audit events go to the log output (target audit) and OTLP.

Authentication: `bearer`.

| Status | Meaning | Body |
|---|---|---|
| 401 | No valid credentials | [ApiErrorBody](#apierrorbody) |
| 404 | No queryable audit store | [ApiErrorBody](#apierrorbody) |

### `GET /api/v1/info`

Authentication: `bearer`.

| Status | Meaning | Body |
|---|---|---|
| 200 | Versions and features; egress, pre-pull and limits with settings:read | [Info](#info) |
| 401 | No valid credentials | [ApiErrorBody](#apierrorbody) |

### `GET /api/v1/sessions`

Sessions of the teams where the caller has sessions:read, newest first. Sessions waiting in a queue are not listed.

Authentication: `bearer`.

| Parameter | In | Type | Required | Description |
|---|---|---|---|---|
| `team` | query | string | no | Only this team (403 without sessions:read there) |
| `owner` | query | string | no | me: only the caller's sessions |
| `state` | query | string | no | starting, ready, ending (ended with ended=true) |
| `kind` | query | string | no | playwright or cdp |
| `limit` | query | integer | no | Page size, default 50, clamped to 1..limits.listMax (at most 200) |
| `after` | query | string | no | The next value of the previous page |
| `ended` | query | boolean | no | true: recently ended sessions seen by this replica |
| `ref` | query | string | no | Only sessions with this client ref (exact match) |

| Status | Meaning | Body |
|---|---|---|
| 200 | A page of sessions | [SessionList](#sessionlist) |
| 400 | Invalid query parameter (details.field) | [ApiErrorBody](#apierrorbody) |
| 401 | No valid credentials | [ApiErrorBody](#apierrorbody) |
| 403 | No sessions:read in the team or in any team | [ApiErrorBody](#apierrorbody) |

### `POST /api/v1/sessions`

Creates an explicit CDP session and returns its session token once. With wait (default true) the answer comes when the browser is ready (201); with wait false it comes at once (202, state queued) and the session starts in the background. The request waits in the team's queue when the team is at its limit, at most the team's queue.maxWaitSeconds or waitSeconds.

Authentication: `bearer`.

| Parameter | In | Type | Required | Description |
|---|---|---|---|---|
| `traceparent` | header | string | no | W3C trace context stored on the session |

Request body (`application/json`): [CreateSession](#createsession). At most 16384 bytes

| Status | Meaning | Body |
|---|---|---|
| 201 | Ready | [CreatedSession](#createdsession) |
| 202 | Accepted (wait false) | [CreatedSession](#createdsession) |
| 400 | Invalid field (details.field), or team_required (details.teams) | [ApiErrorBody](#apierrorbody) |
| 401 | No valid credentials | [ApiErrorBody](#apierrorbody) |
| 403 | No sessions:create in the team, kind_not_allowed, browser_not_allowed | [ApiErrorBody](#apierrorbody) |
| 413 | Body above the limit (details.limit in bytes) | [ApiErrorBody](#apierrorbody) |
| 429 | queue_full, user_limit or rate_limited, with Retry-After | [ApiErrorBody](#apierrorbody) |
| 502 | startup_failed (details.reason, details.message) | [ApiErrorBody](#apierrorbody) |
| 503 | queue_timeout, egress_not_enforced or unavailable | [ApiErrorBody](#apierrorbody) |

### `GET /api/v1/sessions/{id}`

One session, for its owner, a holder of its session token, or a member of its team with sessions:read. A session token failure is always the same 401; a session the caller may not see is 404.

Authentication: `bearer`, `sessionToken`.

| Parameter | In | Type | Required | Description |
|---|---|---|---|---|
| `id` | path | string | yes | Session id |

| Status | Meaning | Body |
|---|---|---|
| 200 | The session | [SessionView](#sessionview) |
| 401 | No valid credentials or session token | [ApiErrorBody](#apierrorbody) |
| 404 | No such session visible to the caller | [ApiErrorBody](#apierrorbody) |
| 429 | Too many failed session token checks, with Retry-After | [ApiErrorBody](#apierrorbody) |

### `DELETE /api/v1/sessions/{id}`

Ends a session: its owner, a holder of its session token, or a member of its team with sessions:end.

Authentication: `bearer`, `sessionToken`.

| Parameter | In | Type | Required | Description |
|---|---|---|---|---|
| `id` | path | string | yes | Session id |

| Status | Meaning | Body |
|---|---|---|
| 202 | Ending |  |
| 204 | Already ended |  |
| 401 | No valid credentials or session token | [ApiErrorBody](#apierrorbody) |
| 403 | Visible but not allowed | [ApiErrorBody](#apierrorbody) |
| 404 | No such session visible to the caller | [ApiErrorBody](#apierrorbody) |

### `GET /api/v1/sessions/{id}/events`

Audit events of one session recorded by the replica that answers, oldest first, at most 100 (live sessions and sessions recently ended there). Allowed like reading the session (owner, session token, sessions:read in the team). session.denied records are not listed; callers other than the owner see navigation URLs reduced to their origin, and session-token holders do not see the pod and node names (detail.pod, detail.node of session.start).

Authentication: `bearer`, `sessionToken`.

| Parameter | In | Type | Required | Description |
|---|---|---|---|---|
| `id` | path | string | yes | Session id |

| Status | Meaning | Body |
|---|---|---|
| 200 | Events | [SessionEventList](#sessioneventlist) |
| 401 | No valid credentials or session token | [ApiErrorBody](#apierrorbody) |
| 404 | No such session visible to the caller | [ApiErrorBody](#apierrorbody) |
| 429 | Too many failed session token checks, with Retry-After | [ApiErrorBody](#apierrorbody) |

### `GET /api/v1/sessions/{id}/screencast`

WebSocket with the read-only live view of a Chromium session: its owner, or a member of its team with sessions:watch (session tokens cannot watch). Sign-in cookie (with Origin) or bearer token. Refused on the handshake: foreign Host 421, foreign Origin or a cookie without Origin 403, no valid credentials 401, shutting down 503. Refused after the upgrade (an LiveViewError message, then a close code, because a browser cannot read the handshake status): not allowed to watch 4403, no such session visible 4404, viewer limit 4429 (reason viewer_limit; liveView.maxViewersPerSession per session and liveView.maxViewersPerUser per user are counted by each broker replica on its own, so with R replicas a session can have up to R times as many viewers), no live view for the session 4409 (reason `live view not available for this session`) or not ready yet 4409 (reason session_not_ready), browser unreachable 1011. A request that is not a WebSocket upgrade gets these as JSON (403, 404, 429, 400). Server messages are JSON text frames: LiveViewTargets, LiveViewFrame (followed by one binary frame with the JPEG), LiveViewEnded (then close 1000), LiveViewError. The only client message is LiveViewSelect (at most 1024 bytes); anything else closes the socket with 1008, a larger message with 1009, and nothing of it reaches the browser. Frames come at most liveView.maxFps per second at most liveView.maxWidth x liveView.maxHeight; a slow viewer gets the newest frames (2 buffered, older ones dropped). Viewers of the same page of a session on the same replica share one screencast of the browser. Viewers other than the owner get URLs reduced to their origin and empty page titles. Opening and closing are audited (session.view.start, session.view.end).

Authentication: `bearer`.

| Parameter | In | Type | Required | Description |
|---|---|---|---|---|
| `id` | path | string | yes | Session id |

| Status | Meaning | Body |
|---|---|---|
| 101 | Switching protocols |  |
| 400 | Not a WebSocket request | [ApiErrorBody](#apierrorbody) |
| 401 | No valid credentials | [ApiErrorBody](#apierrorbody) |
| 403 | Foreign Origin or a cookie without Origin; without an upgrade also a session token or not allowed to watch | [ApiErrorBody](#apierrorbody) |
| 404 | Without an upgrade: no such session visible to the caller | [ApiErrorBody](#apierrorbody) |
| 429 | Too many failed session token checks; without an upgrade also the viewer limits (rate_limited per session with Retry-After, user_limit per user) | [ApiErrorBody](#apierrorbody) |
| 503 | Shutting down | [ApiErrorBody](#apierrorbody) |

### `POST /api/v1/sessions/{id}/token`

Issues a new session token; the old one stops working and every connection opened with it is closed. Only for the session's owner: neither token holders nor team members with sessions:end, who may end the session instead.

Authentication: `bearer`.

| Parameter | In | Type | Required | Description |
|---|---|---|---|---|
| `id` | path | string | yes | Session id |

| Status | Meaning | Body |
|---|---|---|
| 200 | The new token and its URLs | [TokenRotated](#tokenrotated) |
| 400 | The session has no token (implicit session) | [ApiErrorBody](#apierrorbody) |
| 401 | No valid credentials | [ApiErrorBody](#apierrorbody) |
| 403 | Visible but not the owner (session tokens and team members cannot rotate) | [ApiErrorBody](#apierrorbody) |
| 404 | No such session visible to the caller | [ApiErrorBody](#apierrorbody) |

### `GET /api/v1/teams`

Usage and policy of the teams where the caller may read or create sessions. queued counts requests waiting on this replica.

Authentication: `bearer`.

| Status | Meaning | Body |
|---|---|---|
| 200 | Teams | [TeamList](#teamlist) |
| 401 | No valid credentials | [ApiErrorBody](#apierrorbody) |

### `GET /cdp`

WebSocket endpoint for an implicit CDP session (Puppeteer browserWSEndpoint, Playwright connectOverCDP): starts a fresh Chromium for the connection, proxies its browser socket and ends the session when the connection closes. Authorization header only. Team: X-FastSteer-Team or team; ref: X-FastSteer-Ref or ref; labels: X-FastSteer-Label; max TTL: X-FastSteer-Max-Seconds. Refusals before the upgrade are text/plain bodies starting with `FastSteer:`.

Authentication: `bearer`.

| Status | Meaning | Body |
|---|---|---|
| 101 | Switching protocols: the connection is proxied to the browser |  |
| 400 | Not a WebSocket request, invalid header | string |
| 401 | No valid Authorization header | string |
| 403 | No sessions:create in the team, kind not allowed, foreign Origin | string |
| 429 | queue_full, user_limit or rate_limited | string |
| 502 | The browser failed to start | string |
| 503 | queue_timeout, shutting down, egress not enforced | string |

### `GET /cdp/{id}/devtools/browser`

WebSocket to the browser of an explicit CDP session; /cdp/{id}/devtools/page/{target} for a page, and the same under /cdp/{id}/t/{token}/. Client messages pass the FastSteer CDP filter. At most cdp.maxControlConnections connections per session.

Authentication: `sessionToken`, `bearer`.

| Parameter | In | Type | Required | Description |
|---|---|---|---|---|
| `id` | path | string | yes | Session id |

| Status | Meaning | Body |
|---|---|---|
| 101 | Switching protocols |  |
| 401 | No valid session token or credentials | string |
| 403 | Visible but not the owner, or a foreign Origin | string |
| 404 | No such session visible to the caller | string |
| 409 | Not ready yet, or too many control connections | string |
| 410 | Ended | string |

### `GET /cdp/{id}/json/version`

DevTools /json/version of an explicit CDP session, with webSocketDebuggerUrl rewritten to the broker. The same works for /json/list, /json, PUT /json/new?<url>, /json/activate/{target} and /json/close/{target} (/json/protocol answers 404), and under /cdp/{id}/t/{token}/ with the session token in the path. Authentication: the session token (X-FastSteer-Session-Token or Authorization: Bearer fss_...) or the owner's Authorization. Every session token failure is the same 401.

Authentication: `sessionToken`, `bearer`.

| Parameter | In | Type | Required | Description |
|---|---|---|---|---|
| `id` | path | string | yes | Session id |

| Status | Meaning | Body |
|---|---|---|
| 200 | The browser's answer, URLs rewritten |  |
| 401 | No valid session token or credentials | string |
| 403 | Visible but not the owner, or a foreign Origin | string |
| 404 | No such session visible to the caller, or no such endpoint | string |
| 409 | Not ready yet | string |
| 410 | Ended | string |
| 429 | Too many failed session token checks | string |

### `POST /mcp`

Model Context Protocol endpoint (Streamable HTTP, stateless, JSON answers). Tools: list_browsers {}, create_session {team?, ttlSeconds?, ref?, labels?} -> {sessionId, cdpWebSocketUrl, viewUrl, expiresAt}, list_sessions {team?, mine?, limit? (1-50)} -> {items: [SessionView]}, get_session {sessionId} -> SessionView, end_session {sessionId} -> {ended: true}. Each tool is allowed like its REST route. A refused call is a JSON-RPC error whose data.code is the API error code. Origin must be absent or an allowed origin (403); body at most 262144 bytes (413). GET /mcp is part of Streamable HTTP and has no server stream in stateless mode.

Authentication: `bearer`.

Request body (`application/json`): string. A JSON-RPC message

| Status | Meaning | Body |
|---|---|---|
| 200 | JSON-RPC answer |  |
| 202 | Notification accepted |  |
| 401 | No valid credentials | [ApiErrorBody](#apierrorbody) |
| 403 | Foreign Origin | [ApiErrorBody](#apierrorbody) |
| 413 | Body over 262144 bytes |  |

### `GET /playwright`

WebSocket endpoint for Playwright's browserType.connect. Starts a fresh browser session for the connection and ends it when the connection closes. The Playwright version comes from the client's User-Agent. Team: X-FastSteer-Team header or team query parameter; ref: X-FastSteer-Ref or ref; labels: X-FastSteer-Label key=value (repeatable); max TTL: X-FastSteer-Max-Seconds. Refusals before the upgrade are text/plain bodies starting with `FastSteer:`.

Authentication: `bearer`.

| Status | Meaning | Body |
|---|---|---|
| 101 | Switching protocols: the connection is proxied to the browser |  |
| 400 | Not a WebSocket request, unreadable Playwright version, invalid header or launch options | string |
| 401 | No valid Authorization header | string |
| 403 | No sessions:create in the team, browser not allowed, exposeNetwork not allowed | string |
| 428 | Playwright version not supported; the body lists the supported versions | string |
| 429 | The team is at its session limit | string |
| 502 | The browser failed to start or refused the connection | string |
| 503 | Shutting down, no cluster capacity, or egress not enforced | string |

### `GET /playwright/{minor}`

As /playwright, with the Playwright version in the path; it must match the client's User-Agent when that names a Playwright version.

Authentication: `bearer`.

| Parameter | In | Type | Required | Description |
|---|---|---|---|---|
| `minor` | path | string | yes | Playwright major.minor, such as 1.65 |

| Status | Meaning | Body |
|---|---|---|
| 101 | Switching protocols: the connection is proxied to the browser |  |
| 400 | Invalid version, or it differs from the User-Agent | string |
| 401 | No valid Authorization header | string |
| 428 | Playwright version not supported | string |

### `GET /r/{ref}`

Link by client ref (X-FastSteer-Ref), for test reports: redirects to the page of the newest session with this ref in the caller's teams with sessions:read (live or recently ended on the answering replica), otherwise to the session list filtered by the ref. A caller that is not signed in goes to the list page, which asks for a sign-in.

Authentication: `bearer`.

| Parameter | In | Type | Required | Description |
|---|---|---|---|---|
| `ref` | path | string | yes | Client ref: 1-64 of A-Z, a-z, 0-9, '.', '_', '-' |

| Status | Meaning | Body |
|---|---|---|
| 302 | Location: <publicUrl>/sessions/<id> or <publicUrl>/sessions?ref=<ref> |  |
| 400 | Invalid ref | [ApiErrorBody](#apierrorbody) |

## Schemas

### ApiErrorBody

The uniform API error body.

| Field | Type | Required | Description |
|---|---|---|---|
| `code` | string | yes | Error code (`unauthorized`, `forbidden`, ...). |
| `details` | any | no | Details, such as `{"field": "team"}`. |
| `message` | string | yes | Message. |

### AuditEvent

A platform audit event.

| Field | Type | Required | Description |
|---|---|---|---|
| `action` | string | yes | `session.create`, `session.attach`, `session.view.start`, `session.end`, ... |
| `at` | string | yes | When. |
| `detail` | object | yes | Action details (never tokens, cookies, headers or full URLs). |
| `id` | integer | yes | Event number on the answering replica (increasing). |
| `principal` | string | yes | Who: principal name, or the session id for session tokens. |
| `principalKind` | string | no | `user`, `token`, `apiToken`, `sessionToken`, `system` or `none`. |
| `roles` | string | yes | Role names, comma-separated. |
| `scope` | string | no | Team. |

### AuthInfo

Sign-in methods.

| Field | Type | Required | Description |
|---|---|---|---|
| `auditQuery` | boolean | yes | `/api/v1/audit` answers (PostgreSQL store). |
| `managedTokens` | boolean | yes | Managed API tokens. |
| `oidc` | boolean | yes | OIDC sign-in. |

### CdpInfo

The CDP browser.

| Field | Type | Required | Description |
|---|---|---|---|
| `browser` | string | yes | Always `chromium`. |
| `version` | string | yes | Chrome major version. |

### CreateSession

`CreateSession`.

| Field | Type | Required | Description |
|---|---|---|---|
| `browser` | string | no | `chromium` (default). |
| `kind` | string | no | `cdp` (default; the API creates CDP sessions only). |
| `labels` | map of string | no | Labels; keys from the team's userLabels. |
| `ref` | string | no | Client ref: 1-64 of A-Z, a-z, 0-9, `.`, `_`, `-`. |
| `team` | string | no | Team; required when the caller may create in several. |
| `ttl` | [Ttl](#ttl) | no | Requested TTLs, at most the team's maximums. |
| `wait` | boolean | no | Wait until ready (default true). |
| `waitSeconds` | integer | no | Longest wait for a free slot, 1-600 seconds, at most the team's queue.maxWaitSeconds. |

### CreatedSession

A created session with its session token (shown once).

| Field | Type | Required | Description |
|---|---|---|---|
| `session` | [SessionView](#sessionview) | yes | The session. |
| `token` | string | yes | The session token (`fss_` and 43 characters). |
| `urls` | [SessionUrls](#sessionurls) | yes | URLs. |

### EgressInfo

Egress probe result.

| Field | Type | Required | Description |
|---|---|---|---|
| `checkedAt` | string | no | When the probe ran. |
| `reachable` | array of string | no | Targets the probe reached. |
| `status` | string | yes | `unknown`, `enforced`, `notEnforced` or `skipped`. |

### EgressRule

An egress allow rule.

| Field | Type | Required | Description |
|---|---|---|---|
| `cidr` | string | no | Destination CIDR. |
| `fqdn` | string | no | Destination host name (Cilium only). |
| `namespace` | string | no | In-cluster namespace. |
| `podSelector` | map of string | no | In-cluster pod labels. |
| `ports` | array of integer | yes | Ports. |

### Info

What the installation offers.

| Field | Type | Required | Description |
|---|---|---|---|
| `auth` | [AuthInfo](#authinfo) | yes | Sign-in methods. |
| `cdp` | [CdpInfo](#cdpinfo) | yes | The CDP browser. |
| `egress` | [EgressInfo](#egressinfo) | no | Egress probe result (`settings:read`). |
| `limits` | [LimitsInfo](#limitsinfo) | no | Request limits (`settings:read`). |
| `liveView` | [LiveViewInfo](#liveviewinfo) | yes | Live view availability. |
| `playwright` | [PlaywrightInfo](#playwrightinfo) | yes | Playwright versions. |
| `prepull` | array of [PrepullInfo](#prepullinfo) | no | Pre-pull state per image (`settings:read`). |
| `version` | string | yes | FastSteer version. |

### LimitsInfo

Request limits.

| Field | Type | Required | Description |
|---|---|---|---|
| `createsBurst` | integer | yes | Burst of new sessions. |
| `createsPerSecond` | integer | yes | New sessions per second per replica. |
| `listMax` | integer | yes | Largest list page. |
| `startupTimeoutSeconds` | integer | yes | Seconds a session may take to start. |
| `tokenFailuresPerMinute` | integer | yes | Failed session-token checks per minute and client before 429. |

### LiveViewEnded

Live view server message: the session ended; the socket closes with 1000.

| Field | Type | Required | Description |
|---|---|---|---|
| `reason` | string | yes | End reason (`client_closed`, `idle_timeout`, ...). |
| `type` | string | yes | `ended`. |

### LiveViewError

Live view server message: the live view cannot run; the socket closes right after (4403 not
allowed, 4404 no such session, 4429 viewer limit, 4409 no live view or not ready yet, 1011
browser not reachable).

| Field | Type | Required | Description |
|---|---|---|---|
| `code` | string | yes | API error code (`forbidden`, `not_found`, `rate_limited`, `user_limit`, `bad_request` for no live view, `session_not_ready`, `upstream_unavailable`). |
| `message` | string | yes | Message (`live view not available for this session`, ...). |
| `type` | string | yes | `error`. |

### LiveViewFrame

Live view server message: one frame follows as a binary message (JPEG).

| Field | Type | Required | Description |
|---|---|---|---|
| `at` | string | yes | When the broker received the frame (RFC 3339). |
| `height` | integer | yes | Device height in CSS pixels. |
| `target` | string | yes | The target shown. |
| `type` | string | yes | `frame`. |
| `width` | integer | yes | Device width in CSS pixels. |

### LiveViewInfo

Live view availability per session kind.

| Field | Type | Required | Description |
|---|---|---|---|
| `cdp` | boolean | yes | CDP sessions. |
| `playwright` | boolean | yes | Playwright sessions (Chromium). |

### LiveViewSelect

Live view client message: show another page target.

| Field | Type | Required | Description |
|---|---|---|---|
| `target` | string | yes | A target id from the last LiveViewTargets. |
| `type` | string | yes | `select`. |

### LiveViewTarget

A page target in the live view.

| Field | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | CDP target id. |
| `title` | string | yes | Page title; empty unless the viewer owns the session (titles carry what paths carry). |
| `type` | string | yes | Always `page`. |
| `url` | string | yes | URL; only its origin unless the viewer owns the session. |

### LiveViewTargets

Live view server message: the page targets (sent at once and on every change).

| Field | Type | Required | Description |
|---|---|---|---|
| `items` | array of [LiveViewTarget](#liveviewtarget) | yes | Targets. |
| `type` | string | yes | `targets`. |

### Owner

The owner of a session.

| Field | Type | Required | Description |
|---|---|---|---|
| `kind` | string | yes | `user`, `token` or `apiToken`. |
| `name` | string | yes | Principal name. |

### PlaywrightInfo

Supported Playwright versions.

| Field | Type | Required | Description |
|---|---|---|---|
| `browsers` | map of array of string | yes | Browsers of each minor. |
| `supported` | array of string | yes | Supported minors, ascending (`1.65`). |

### PrepullInfo

Pre-pull state of one image.

| Field | Type | Required | Description |
|---|---|---|---|
| `key` | string | yes | Image key (`playwright-1.65`, `cdp-chromium`). |
| `nodesDesired` | integer | yes | Nodes it should be on. |
| `nodesReady` | integer | yes | Nodes where it is pulled. |
| `ready` | boolean | yes | Pulled on every desired node. |

### SessionEventList

Events of a session.

| Field | Type | Required | Description |
|---|---|---|---|
| `items` | array of [AuditEvent](#auditevent) | yes | Events, oldest first. |

### SessionLinks

Links of a session.

| Field | Type | Required | Description |
|---|---|---|---|
| `self` | string | yes | The session page. |

### SessionList

A page of sessions.

| Field | Type | Required | Description |
|---|---|---|---|
| `items` | array of [SessionView](#sessionview) | yes | Sessions. |
| `next` | string | no | The after value of the next page; null on the last page. |

### SessionUrls

URLs of a CDP session; the first two carry the session token.

| Field | Type | Required | Description |
|---|---|---|---|
| `cdpHttp` | string | yes | DevTools HTTP base with the token in the path. |
| `cdpWebSocket` | string | yes | Browser WebSocket with the token in the path. |
| `cdpWebSocketHeaderAuth` | string | yes | Browser WebSocket for clients that send the token in a header. |
| `view` | string | yes | The session page. |

### SessionView

A session.

| Field | Type | Required | Description |
|---|---|---|---|
| `attached` | integer | yes | Open control connections. |
| `browser` | string | yes | `chromium`, `firefox` or `webkit`. |
| `client` | string | no | The client's User-Agent, sanitized. |
| `createdAt` | string | yes | Creation time. |
| `endMessage` | string | no | End message from the pod status. |
| `endReason` | string | no | End reason. |
| `endedAt` | string | no | End time. |
| `expiresAt` | string | yes | createdAt + ttl.maxSeconds. |
| `id` | string | yes | Session id (26 characters of a-z and 2-7). |
| `idleSince` | string | no | Since when nothing is attached. |
| `image` | string | yes | Image reference. |
| `kind` | string | yes | `playwright` or `cdp`. |
| `labels` | map of string | yes | Labels. |
| `links` | [SessionLinks](#sessionlinks) | yes | Links. |
| `liveView` | boolean | yes | A live view is available. |
| `owner` | [Owner](#owner) | yes | Owner. |
| `readyAt` | string | no | Ready time. |
| `ref` | string | no | Client ref. |
| `state` | string | yes | `queued`, `starting`, `ready`, `ending` or `ended`. |
| `team` | string | yes | Team. |
| `ttl` | [Ttl](#ttl) | yes | TTLs. |
| `version` | string | yes | Playwright minor or Chrome major. |

### TeamEgress

Egress of a team (enforced by NetworkPolicy).

| Field | Type | Required | Description |
|---|---|---|---|
| `allow` | array of [EgressRule](#egressrule) | yes | Extra destinations. |
| `internet` | boolean | yes | Public internet allowed. |

### TeamInfo

A team's usage and policy.

| Field | Type | Required | Description |
|---|---|---|---|
| `active` | integer | yes | Sessions ready or ending. |
| `browsers` | array of string | yes | Allowed browsers. |
| `egress` | [TeamEgress](#teamegress) | yes | Egress. |
| `kinds` | array of string | yes | Allowed kinds. |
| `limit` | integer | yes | The team's session limit. |
| `maxSessionsPerUser` | integer | yes | Per-user soft limit. |
| `name` | string | yes | Team name. |
| `queue` | [TeamQueue](#teamqueue) | yes | Queue settings. |
| `queued` | integer | yes | Requests waiting on this replica. |
| `starting` | integer | yes | Sessions starting. |
| `ttl` | [TeamTtl](#teamttl) | yes | TTL settings. |

### TeamList

Teams.

| Field | Type | Required | Description |
|---|---|---|---|
| `items` | array of [TeamInfo](#teaminfo) | yes | Teams. |

### TeamQueue

Queue settings of a team.

| Field | Type | Required | Description |
|---|---|---|---|
| `maxLength` | integer | yes | Waiting requests per replica. |
| `maxWaitSeconds` | integer | yes | Longest wait. |

### TeamTtl

TTL settings of a team.

| Field | Type | Required | Description |
|---|---|---|---|
| `idleDefaultSeconds` | integer | yes | Idle TTL when none is asked for. |
| `idleMaxSeconds` | integer | yes | Largest idle TTL. |
| `maxDefaultSeconds` | integer | yes | Max TTL when none is asked for. |
| `maxMaxSeconds` | integer | yes | Largest max TTL. |

### TokenRotated

A new session token.

| Field | Type | Required | Description |
|---|---|---|---|
| `token` | string | yes | The new session token. |
| `urls` | [SessionUrls](#sessionurls) | yes | URLs with the new token. |

### Ttl

TTLs in seconds.

| Field | Type | Required | Description |
|---|---|---|---|
| `idleSeconds` | integer | no | Idle TTL (CDP sessions: time without an attached connection). |
| `maxSeconds` | integer | no | Max TTL. |


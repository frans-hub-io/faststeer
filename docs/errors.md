# Error codes

REST and MCP errors have the body `{"code", "message", "details"?}`. WebSocket routes refuse before the upgrade with a
plain-text body that Playwright and CDP clients print.

| Code | HTTP | When |
|---|---|---|
| `unauthorized` | 401 | No valid credentials. Every session-token failure answers the same way. |
| `forbidden` | 403 | Missing permission, or a foreign `Origin`. |
| `misdirected_host` | 421 | The `Host` header is not in `config.server.allowedHosts`. |
| `not_found` | 404 | Unknown route, or a session the caller cannot see. |
| `bad_request` | 400 | An invalid field. `details.field` names it. |
| `team_required` | 400 | The caller may create in several teams and named none. `details.teams` lists them. |
| `playwright_version_unknown` | 400 | No readable Playwright version and no version in the path. |
| `playwright_version_unsupported` | 428 | The client's minor version is not configured. `details.supported` lists the versions. |
| `browser_not_allowed` | 403 | The team does not allow the browser. |
| `kind_not_allowed` | 403 | The team does not allow the session kind. |
| `session_not_ready` | 409 | A client attached before the session was ready. |
| `too_many_attachments` | 409 | The session has the most connections it allows. |
| `session_ended` | 410 | The session has ended. `details.reason` says why. |
| `payload_too_large` | 413 | The body is over its limit. `details.limit` is in bytes. |
| `headers_too_large` | 431 | The request headers are over their limit. |
| `queue_full` | 429 | The team's queue is full. |
| `user_limit` | 429 | The per-user session limit is reached. |
| `rate_limited` | 429 | Too many requests. Wait for the `Retry-After` time. |
| `token_limit` | 429 | Too many API tokens of one creator or in the installation. `details.limit` is the limit; revoke tokens that are not used. |
| `startup_failed` | 502 | The pod did not become ready. `details.reason` and `details.message` say why. |
| `upstream_unavailable` | 502 | The pod could not be reached after it was ready. |
| `queue_timeout` | 503 | Waited the maximum for a slot. Wait for `Retry-After`. |
| `egress_not_enforced` | 503 | The egress check failed and `egress.verify` is `required`. |
| `unavailable` | 503 | The Kubernetes API is unreachable, state is not yet loaded, or the broker is shutting down. |

## End reasons

A session's `endReason` is one of: `client_closed`, `ended_by_user`, `ended_by_admin`, `idle_timeout`, `max_ttl`,
`startup_timeout`, `image_pull`, `unschedulable`, `startup_failed`, `crashed`, `oom_killed`, `evicted`, `node_lost`,
`orphaned`, `queue_timeout`, `upstream_rejected`, `shutdown` and `unknown`.

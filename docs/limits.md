# Limits

Every input has a limit. Exceeding one gives an error that names the limit and its unit. Where a limit can be
configured, the table names the setting; the broker clamps it to the stated minimum and ceiling and refuses a value
outside that range at start. A limit marked `none` has no setting: its default applies.

| Limit | Default | Smallest | Ceiling | Setting | When exceeded |
|---|---|---|---|---|---|
| request headers | 16 KiB | 4 KiB | 64 KiB | none | 431 headers_too_large |
| request header count | 100 | 10 | 100 | none | 431 headers_too_large |
| parsed User-Agent | 256 B | 256 B | 256 B | none | Beyond the limit the User-Agent is not read |
| session request body | 16 KiB | 1 KiB | 64 KiB | none | 413 payload_too_large |
| MCP request body | 256 KiB | 1 KiB | 1 MiB | none | 413 payload_too_large |
| JSON nesting depth | 16 | 4 | 32 | none | 400 |
| launch options | 4 KiB | 1 KiB | 16 KiB | none | 400 |
| launch option timeout | 60 000 ms | 0 ms | 60 000 ms | none | Value is lowered to the limit |
| launch option slowMo | 2 000 ms | 0 ms | 2 000 ms | none | Value is lowered to the limit |
| ref | 64 B | 1 B | 64 B | none | 400 |
| labels | 8 | 0 | 16 | none | 400 |
| label value | 63 B | 1 B | 63 B | none | 400 |
| team name | 30 B | 1 B | 30 B | none | Configuration error |
| URL of /json/new | 8 KiB | 8 KiB | 8 KiB | none | 400 |
| CDP client message | 16 MiB | 1 KiB | 64 MiB | `cdp.maxClientMessageBytes` | Connection closed (1009) |
| CDP browser message | 64 MiB | 1 KiB | 256 MiB | `cdp.maxBrowserMessageBytes` | Connection closed (1009) |
| message memory of a broker replica | 192 MiB | 32 MiB | 16 GiB | `limits.messageMemoryBytes` | The message waits up to 30 s, then the connection is closed (1013) |
| time to send one CDP message | 30 s, and 1 s for every 256 KiB | | | none | Connection closed (1008 or 1011) |
| method name or session id of a CDP command | 1 KiB | 1 KiB | 1 KiB | none | Connection closed (1008) |
| URL of a navigation command | 2 MiB | 2 MiB | 2 MiB | none | The command is refused |
| params of a command the broker rewrites | 64 KiB | 64 KiB | 64 KiB | none | The command is refused |
| answer to /json/list | 1 MiB, 1 024 entries | | | none | 502 |
| /json requests per session | 1 at a time | 1 | 1 | none | The next one waits up to 15 s, then 503 |
| CDP messages | 2 000/s | 1/s | 20 000/s | none | Messages are delayed, never dropped |
| control connections | 4 | 1 | 16 | `cdp.maxControlConnections` | 409 too_many_attachments |
| viewers per session | 5 | 1 | 20 | `liveView.maxViewersPerSession` | 429 |
| viewers per user | 10 | 1 | 50 | `liveView.maxViewersPerUser` | 429 |
| live view frame rate | 5 fps | 1 fps | 15 fps | `liveView.maxFps` | Frame rate is capped |
| live view width | 1 280 px | 64 px | 1 920 px | `liveView.maxWidth` | Frames are limited to this size |
| live view height | 800 px | 64 px | 1 080 px | `liveView.maxHeight` | Frames are limited to this size |
| buffered frames | 2 | 2 | 2 | none | Older frames are dropped |
| live view message | 1 KiB | 1 KiB | 1 KiB | none | Connection closed (1008 or 1009) |
| queue length | 100 | 0 | 1 000 | `queue.maxLength` | 429 queue_full |
| queue wait | 120 s | 0 s | 600 s | `queue.maxWaitSeconds` | 503 queue_timeout |
| session creates | 10/s | 1/s | 10 000/s | `limits.createsPerSecond` | 429 rate_limited with Retry-After |
| session create burst | 20 | 1 | 10 000 | `limits.createsBurst` | 429 rate_limited with Retry-After |
| session token failures per client address | 20/min | 1/min | 10 000/min | `limits.tokenFailuresPerMinute` | 429, before the token is checked |
| sign-in cookie and API token failures per client address | 20/min | 1/min | 10 000/min | `limits.tokenFailuresPerMinute` | 429, before the credential is looked up |
| API token creates | 10/s | 1/s | 10 000/s | `limits.createsPerSecond` | 429 rate_limited with Retry-After |
| API token create burst | 20 | 1 | 10 000 | `limits.createsBurst` | 429 rate_limited with Retry-After |
| API tokens per creator | 100 | 1 | 1 000 | `limits.tokensPerCreator` | 429 token_limit |
| API tokens | 5 000 | 1 | 10 000 | `limits.tokensTotal` | 429 token_limit |
| API token lifetime | 365 days | 1 day | 3 650 days | `platform.tokenMaxDays` | 400 |
| idle TTL | 300 s | 1 s | 3 600 s | `ttl.idleDefaultSeconds`, `ttl.idleMaxSeconds` | Requests are lowered to the ceiling, never raised |
| max TTL | 3 600 s | 1 s | 86 400 s | `ttl.maxDefaultSeconds`, `ttl.maxMaxSeconds` | Requests are lowered to the ceiling, never raised |
| startup timeout | 60 s | 1 s | 600 s | `sessions.startupTimeoutSeconds` | 502 startup_failed |
| page size | 50 | 1 | 200 | `limits.listMax` | Page size is clamped |
| upstream error body | 16 KiB | 16 KiB | 16 KiB | none | Truncated |
| configuration file | 1 MiB | 1 MiB | 1 MiB | none | Startup error |
| teams | 500 | 0 | 500 | none | Startup error |
| allow-list entries | 64 | 0 | 64 | none | Startup error |
| Playwright versions | 12 | 0 | 12 | none | Startup error |
| sessions per team | 10 | 1 | 10 000 | `maxSessions`, `maxSessionsPerUser` | 429 or queued |
| annotations of a session pod | 8 KiB | 8 KiB | 8 KiB | none | The session is refused |
| FastProof signal detail | 4 KiB | 4 KiB | 4 KiB | none | Not reached with the fields the broker sends |
| FastProof signal retries | 3 | 3 | 3 | none | Signal is dropped and counted |

Team settings (`queue`, `ttl`, `maxSessions`, `maxSessionsPerUser`) go under `config.defaults` or a team; `cdp.*`,
`liveView.*`, `limits.*`, `platform.*` and `sessions.*` go under `config` in the chart values. See
[Teams and quotas](teams.md) and [Live view](live-view.md).

## Failed credentials

Each broker replica counts failed credentials per client address (an IPv6 address counts by its /64 network), session
tokens apart from sign-in cookies and API tokens. Requests with a valid credential do not count, however many run at
once. A credential that was accepted from an address in the last 25 hours, and a sign-in, API token or session token
that was given to it, keep working when failures of somebody else at the same address have used up its limit. They are
checked as always, so a revoked or expired one stops working. Any other credential from that address gets `429` with
`Retry-After` until the limit refills. Each replica remembers on its own, at most 10 000 credentials, and forgets them
when it restarts.

Behind an ingress or gateway the client address is known only with `config.server.trustedProxies`, and behind a Service
of type `NodePort` or `LoadBalancer` only when the Service keeps it; see [Install](install.md#behind-an-ingress).

## API tokens

`limits.tokensPerCreator` counts the active managed tokens that one person or static token created, together with the
tokens that those tokens created; `limits.tokensTotal` counts all active managed tokens. A creator can also create at
most ten times `limits.tokensPerCreator` in 24 hours, revoked and expired tokens included. Creates also have the rate
of session creates (`limits.createsPerSecond`, `limits.createsBurst`), again for the creator together with its tokens.
Revoke tokens that are no longer used to make room. Existing tokens above a cap keep working; only new ones are
refused. Replicas do not wait for each other, so creates at the same moment can go over a cap by a few.

Revoked and expired tokens stay in the list for up to 90 days. Of those older than 24 hours FastSteer keeps the newest
`limits.tokensPerCreator` of each creator, and the store holds at most twice `limits.tokensTotal` tokens; the oldest
ended ones are deleted first. Active tokens are never deleted this way.

Identifier formats are fixed too. A session id is 26 characters of `a-z` and `2-7`. A session token is `fss_` and
43 base64url characters. A CDP target id is 32 hexadecimal characters or a 36-character UUID. A wrong format answers
`401` on a token path and `404` elsewhere.

The Playwright WebSocket is not parsed by the broker, so it has no message limits; its lifetime is bounded by the
maximum lifetime of the session.

## Large answers

Screenshots, PDFs and traces pass through the broker piece by piece, over CDP and over Playwright, so their size costs
it no memory. Over CDP one answer may have 64 MiB by default. Chrome sends binary data as base64, which makes it a
third larger, so that is a PNG or PDF of about 48 MB. For larger files raise `cdp.maxBrowserMessageBytes`, or let Chrome
return a stream (`transferMode: ReturnAsStream`) and read it with `IO.read`. Playwright has no such limit.

Messages from CDP clients are different: the broker reads each one before it passes it on, so it holds the whole
message. All messages it holds, live view frames included, share `limits.messageMemoryBytes`. One team gets at most half
of it and one session a sixth, and always enough for one message of `cdp.maxClientMessageBytes`. Messages up to 32 KiB
are not counted. See [Sizing](sizing.md#broker-memory).

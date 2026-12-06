# Audit

FastSteer records security-relevant actions as structured audit events. An event holds a time, the principal, the
team, an action and details. Details never contain tokens, cookies, headers or full URLs.

## Where events go

- **Log output.** With `config.audit.stdout: true` (the default) every event is one JSON line with target `audit`.
  Collect it with your log pipeline.
- **OpenTelemetry.** With `otel.endpoint` set, events are also exported as OTLP log records named
  `faststeer.<action>`, with the trace id when the client sent a `traceparent`.
- **Per session.** `GET /api/v1/sessions/{id}/events` returns the latest events of one session seen by the replica that
  answers (up to 100).

`GET /api/v1/audit` exists for stores that can be queried, and this version has no such store: it answers `404`, and
`auditQuery` is `false` in `GET /api/v1/info`. Use your log store for queries.

## Events

| Action | When | Details include |
|---|---|---|
| `session.create` | A session is created. | kind, browser, version, image, lifetimes, ref, labels, client, whether it is implicit, dropped launch options |
| `session.queue` | A request waits for a slot. | position, queue length |
| `session.start` | The browser is ready. | pod, node, whether a warm pod was used, start time |
| `session.attach`, `session.detach` | A client connects or disconnects. | route, how it authenticated, bytes in and out, seconds |
| `session.view.start`, `session.view.end` | Someone opens or closes the live view. | viewer, seconds |
| `session.token.rotate` | A session token is replaced. | |
| `session.end` | A session ends. | reason, message, who ended it, duration |
| `session.denied` | A request to a session is refused. | route, reason (bad token, not owner, team, origin), client address |
| `cdp.blocked` | A CDP command is blocked by policy. | method, reason |
| `navigation.requested` | A client asks the browser to navigate. | the URL reduced to its origin, how it was requested |
| `playwright.expose_network` | A client uses `exposeNetwork`. | the requested value |

`config.cdp.navigationAudit` sets how much of a URL a navigation event keeps: `off`, `origin` (default) or `path`.
Paths can hold sensitive data, so keep `origin` unless you need more.

## Handling the logs

Audit events record who did what and from where. Keep them in a store with the access control you use for other
security events, and set a retention period that fits your policy.

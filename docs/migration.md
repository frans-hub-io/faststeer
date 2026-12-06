# Migration

FastSteer speaks the Playwright server protocol and the Chrome DevTools Protocol. It does not speak WebDriver, so
Selenium tests do not run on it. This page maps what you use today to what you change.

## What to prepare

1. Install FastSteer ([Getting started](getting-started.md)) with a team for each group that shares a quota.
2. Give people OIDC roles, and give CI a token ([Teams and quotas](teams.md)).
3. Add the Playwright versions your suites use to `config.playwright.versions`, and check them with
   `GET /api/v1/info`.
4. Switch one suite at a time, and compare start times and failures in the [dashboard](metrics.md).

## From plain `playwright run-server`

If you run `npx playwright run-server` on a machine or in a pod and connect with `browserType.connect`:

| Before | After |
|---|---|
| `ws://host:3000/` | `wss://faststeer.example.com/playwright` |
| No authentication, or a network rule. | `Authorization: Bearer <token>` in the connection headers. |
| One server, one browser at a time, restarted by hand. | A fresh pod per connection, up to the team's `maxSessions`, queued beyond it. |
| The server's Playwright version must match every client. | Each client gets a server of its own version, from the configured list. |

Keep the client version in your `package.json` within the configured list. Launch options other than the
[allow-list](playwright.md#launch-options) are dropped, and `exposeNetwork` is off until a team turns it on.

## From Browserless

Browserless offers WebSocket endpoints for Puppeteer and Playwright, usually with a `token` query parameter.

| Before | After |
|---|---|
| Puppeteer `connect({ browserWSEndpoint: 'wss://host?token=...' })` | Create a CDP session and use `urls.cdpWebSocket`, or connect to `wss://faststeer.example.com/cdp` with an `Authorization` header. See [CDP and agents](clients.md). |
| Playwright `connect` or `connectOverCDP` to the same endpoint | `chromium.connect('wss://faststeer.example.com/playwright', { headers })` for Playwright servers, or `connectOverCDP` with `urls.cdpHttp`. |
| Launch flags in the URL | Not accepted. Operators set browser flags for CDP sessions (`config.cdp.args`). |
| REST functions (`/screenshot`, `/pdf`, and so on) | Not offered. Drive the browser through a client. |
| Concurrency and queue settings of the service | `maxSessions` and `queue` per team. |

## From Moon

Moon is a browser grid with one URL per protocol.

| Before | After |
|---|---|
| Playwright endpoint with the browser and version in the path | `wss://faststeer.example.com/playwright`; the version comes from the client, the browser from `chromium.connect`, `firefox.connect` or `webkit.connect`. |
| Chrome DevTools sessions | A CDP session as above. |
| Selenium or WebDriver tests | Port to Playwright, or keep them on Moon. FastSteer has no WebDriver endpoint. |
| Quota per user or namespace | Team quotas and `maxSessionsPerUser`. |
| Video and VNC | The [live view](live-view.md) shows the browser. Video recording is not offered. |

## From Selenosis

Selenosis runs Selenium (WebDriver) sessions in pods.

| Before | After |
|---|---|
| A WebDriver hub URL | Not available. Move the tests to Playwright, or run both products side by side while you port. |
| Browser pods per session | Same idea: one pod per session, deleted when the session ends. |
| Session routing by pod address | Sessions have random ids and tokens, and the broker is the only entrance. |
| Limits on concurrent sessions | Team limits with a queue, and network rules per team. |

## From a hand-made CDP setup

If agents start `chrome --remote-debugging-port` themselves, create sessions through the REST API or the
[MCP server](mcp.md) instead, and give each agent a token for its team. Egress is then controlled by the team's
[network rules](egress.md) and not by what each browser is allowed to open.

## Checks after the switch

- Every suite connects with a supported client version (`faststeer_playwright_requests_total{version="unsupported"}`
  should stay at zero).
- Teams have enough slots for your peak (`faststeer_queue_length` stays at zero).
- Tests that need internal hosts have `egress.allow` entries for them.
- Tokens are not in access logs ([CDP and agents](clients.md#keep-tokens-out-of-logs)).

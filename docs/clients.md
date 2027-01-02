# CDP and agents

A CDP session is created through the REST API and answers with URLs that already carry a session token. The token
authenticates only that session.

```sh
curl -sS -X POST https://faststeer.example.com/api/v1/sessions \
  -H "Authorization: Bearer $FASTSTEER_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"kind": "cdp", "team": "web", "wait": true}'
```

The response holds the session, its `token` (shown once) and these URLs:

| Field | Use |
|---|---|
| `urls.cdpWebSocket` | The browser WebSocket with the token in the path. |
| `urls.cdpHttp` | The DevTools HTTP base with the token in the path (`/json/version` and the rest). |
| `urls.cdpWebSocketHeaderAuth` | The browser WebSocket without a token in the URL; send `X-FastSteer-Session-Token: <token>` or `Authorization: Bearer <token>`. |
| `urls.view` | The session page in the web interface. |

Use the path form with tools that cannot set headers.

The request accepts `team`, `ttl` (`idleSeconds`, `maxSeconds`, both at most the team's ceilings), `ref`, `labels`,
`wait` (default `true`: answer when the browser is ready) and `waitSeconds` (how long to wait for a free slot). With
`wait: false` the answer is `202` at once and you poll `GET /api/v1/sessions/{id}` until `state` is `ready`.

### Without a prior API call

A CDP client that can send an `Authorization` header can connect straight to `wss://faststeer.example.com/cdp`.
The broker creates a session for that one connection and ends it when the connection closes. The team, ref, label
and lifetime headers of [Playwright](playwright.md#headers) apply here too.

## Puppeteer

```js
import puppeteer from 'puppeteer-core';

const browser = await puppeteer.connect({ browserWSEndpoint: urls.cdpWebSocket });
const page = await browser.newPage();
await page.setContent('<h1>hello</h1>');
await browser.disconnect();
```

## Playwright over CDP

```js
import { chromium } from 'playwright-core';

const browser = await chromium.connectOverCDP(urls.cdpHttp);
```

## browser-use

```python
from browser_use import Browser

browser = Browser(cdp_url=urls["cdpHttp"])
```

browser-use cannot send headers on the WebSocket handshake, so it needs the path token. A token in a URL ends up in
any log that records paths, so see [Keep tokens out of logs](#keep-tokens-out-of-logs).

## Playwright MCP

```sh
npx @playwright/mcp --cdp-endpoint "$CDP_HTTP_URL"
```

To let an agent create the browser itself, use the FastSteer [MCP server](mcp.md) next to it.

## The DevTools endpoints

Under `/cdp/{id}/` (or `/cdp/{id}/t/{token}/` with the token in the path) the broker offers the endpoints that CDP
clients use:

| Endpoint | Notes |
|---|---|
| `GET /json/version`, `GET /json/list`, `GET /json` | The WebSocket URLs in the answers point at the broker, not at the pod. |
| `PUT /json/new?<url>` | Opens a tab. The URL must be an `http`, `https` or `about:blank` address. |
| `GET /json/activate/{target}`, `GET /json/close/{target}` | As in Chrome: `200`, or `404` when there is no such tab. |
| `GET /devtools/browser` (WebSocket) | The browser socket. |
| `GET /devtools/page/{target}` (WebSocket) | One page's socket. |

The answers come from the broker: always JSON or plain text, with the fields of a tab that Chrome documents and no others.
The broker sends one such request to a browser at a time.

`/json/protocol` is not offered and answers `404`. Clients use the protocol definition they bundle, which is what
Puppeteer, Playwright and browser-use do. A session accepts up to four connections to its browser socket at once.

The broker reads each command a client sends. It refuses navigations to schemes other than `http`, `https` and
`about:blank`, and it blocks a few commands that could reach outside the session (downloads outside the temporary
directory, file inputs outside `/tmp`, proxies unless the team allows them). A blocked command gets a CDP error reply
that starts with `FastSteer policy:`, and the block is counted in `faststeer_cdp_blocked_total` and audited.

A connection that is closed with code 1013 met a broker without room for a large message: connect again and send it
later. [Limits](limits.md#large-answers) says what fits.

## End a session

```sh
curl -sS -X DELETE -H "Authorization: Bearer $FASTSTEER_TOKEN" \
  https://faststeer.example.com/api/v1/sessions/$SESSION_ID
```

A session also ends on its idle and maximum lifetimes. Disconnecting a client does not end it.

## Rotate a token

```sh
curl -sS -X POST -H "Authorization: Bearer $FASTSTEER_TOKEN" \
  https://faststeer.example.com/api/v1/sessions/$SESSION_ID/token
```

The answer holds the new token and URLs. The old token stops working within a few seconds on every replica.

## Keep tokens out of logs

The path form puts the session token in the URL. The broker never logs the raw path (it logs `/cdp/:id/t/:token/...`)
and keeps ids and tokens out of metric labels and error bodies. The components in front of the broker are yours, so:

- Mask or drop the token segment in ingress, gateway, WAF and mesh access logs, or use the header form where the
  client allows it. For nginx-based controllers, for example:

```nginx
map $request_uri $faststeer_uri {
  ~^(?<head>/cdp/[^/]+/t/)[^/?]+(?<tail>.*)$ "${head}masked${tail}";
  default $request_uri;
}
```

  and log `$faststeer_uri` instead of `$request_uri`.
- Do not set the broker's log level to `trace` in production.
- Rotate the token of a session if a URL that carried it was logged.

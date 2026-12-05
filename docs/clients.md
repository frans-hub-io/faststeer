# CDP clients

A CDP session is created through the REST API and answers with URLs that already carry a session token. The token
authenticates only that session.

```sh
curl -sS -X POST https://faststeer.example.com/api/v1/sessions \
  -H "Authorization: Bearer $FASTSTEER_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"kind": "cdp", "team": "web", "wait": true}'
```

The response holds `urls.cdpWebSocket` and `urls.cdpHttp` (token in the path) and `urls.cdpWebSocketHeaderAuth`
(token in the `Authorization` header). Use the path form with tools that cannot set headers.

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

browser-use cannot send headers on the WebSocket handshake, so it needs the path token. A token in a URL is easy to
leak through logs of the proxies in front of the broker: mask or drop the path from their access logs, or use the
header form where the client allows it (see [Security model](security-model.md#logging-and-redaction)).

## Playwright MCP

```sh
npx @playwright/mcp --cdp-endpoint "$CDP_HTTP_URL"
```

## End a session

```sh
curl -sS -X DELETE -H "Authorization: Bearer $FASTSTEER_TOKEN" \
  https://faststeer.example.com/api/v1/sessions/$SESSION_ID
```

A session also ends on its idle and maximum lifetimes. Disconnecting a client does not end it.

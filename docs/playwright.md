# Playwright

FastSteer speaks the Playwright server protocol. A Playwright client connects with `browserType.connect` to
`/playwright`, the broker starts a pod that runs a Playwright server of the same version as the client, and the
connection is passed through unchanged. Nothing in your tests changes except the connection.

## Connect

```js
import { chromium } from 'playwright-core';

const browser = await chromium.connect('wss://faststeer.example.com/playwright', {
  headers: {
    Authorization: `Bearer ${process.env.FASTSTEER_TOKEN}`,
    'X-FastSteer-Team': 'web',
  },
});
const context = await browser.newContext();
const page = await context.newPage();
await page.goto('https://example.com');
await browser.close();
```

With `@playwright/test`, set the connection once:

```ts
import { defineConfig } from '@playwright/test';

export default defineConfig({
  use: {
    connectOptions: {
      wsEndpoint: 'wss://faststeer.example.com/playwright',
      headers: {
        Authorization: `Bearer ${process.env.FASTSTEER_TOKEN}`,
        'X-FastSteer-Team': 'web',
      },
    },
  },
});
```

Python, Java and .NET clients send the same headers through their `connect` options.

The session ends when the connection closes, so call `browser.close()` or let the test runner do it. A client that
vanishes without closing is detected when its connection drops.

### Headers

| Header | Meaning |
|---|---|
| `Authorization: Bearer <token>` | Required. Cookies never authenticate this route. |
| `X-FastSteer-Team` | The team to run in. Required only when your token may create sessions in several teams. |
| `X-FastSteer-Ref` | A reference of up to 64 characters (`A-Z`, `a-z`, `0-9`, `.`, `_`, `-`) to find the session later. |
| `X-FastSteer-Label` | `key=value`, repeatable. Keys must be in the team's `userLabels`. |
| `X-FastSteer-Max-Seconds` | A shorter maximum lifetime than the team's default. Never longer than the team's ceiling. |
| `traceparent` | W3C trace context. It is stored on the session and used for [FastProof](fastproof.md) signals. |

Playwright itself adds `X-Playwright-Browser`, `X-Playwright-Launch-Options` and, for `exposeNetwork`,
`X-Playwright-Proxy`. The team and browser may also be given as query parameters (`team`, `browser`, `ref`) when a
client cannot set headers.

## Versions and the 428 rule

The broker reads the Playwright version from the client's `User-Agent` (`Playwright/1.65.1 ...`). A Playwright server
and client must match in major and minor version, so each supported minor has its own images
(`config.playwright.versions`). The broker picks the pod that matches the client.

If the client's minor version is not configured, the answer is `428 Precondition Required` with a plain-text body:

```
FastSteer: Playwright client 1.62.0 is not supported.
Supported Playwright versions: 1.63, 1.64, 1.65.
Install a supported version (npm i -D @playwright/test@1.65) or ask your FastSteer admin to add 1.62.
```

Fix it on the client side by installing a supported version, or ask the operator to add the minor version (see
[Install](install.md) and [Upgrade](upgrade.md)). `GET /api/v1/info` lists the supported versions. The metric
`faststeer_playwright_requests_total` counts requests by version, including `unsupported` and `unknown`.

A client that sends no Playwright `User-Agent` can name the version in the path: `/playwright/1.65`. If both are
present they must agree, otherwise the answer is `400`. With neither, the answer is `400 playwright_version_unknown`.

## Browsers

Chromium, Firefox and WebKit are available when the image for that version provides them
(`config.playwright.versions[].browsers`). Teams can narrow the list with `browsers`. A browser a team may not use
answers `403 browser_not_allowed`. Pick the browser as you normally do (`chromium.connect`, `firefox.connect`,
`webkit.connect`).

Chromium sessions have a [live view](live-view.md) when `config.playwright.liveView` is on (the default).

## Launch options

Playwright passes launch options to the server. The broker lets a small allow-list through and drops everything
else, and names what it dropped in the `session.create` audit event:

| Option | Rule |
|---|---|
| `headless` | Always `true`. |
| `timeout` | At most 60 000 ms. |
| `slowMo` | At most 2 000 ms. |
| `channel` | Must be one of the image's `channels`. |
| `proxy` | Only for teams with `allowClientProxy: true`. |

## exposeNetwork

`exposeNetwork` lets the browser reach hosts through the client's machine. It is off by default
(`config.playwright.allowExposeNetwork: false`). Turn it on per team with `allowExposeNetwork: true`, and narrow what
a client may ask for with `exposeNetworkPatterns` (the default is `<loopback>` only). Each use is audited. Traffic
that goes through the client does not pass the team's egress rules, so enable it only where that is intended.

## Errors you may see

| Status | Meaning |
|---|---|
| `401` | No valid token. |
| `403` | The token cannot create sessions in that team, or the browser is not allowed. |
| `428` | Unsupported Playwright version. |
| `429` | The team's queue is full, the per-user limit is reached, or you are creating sessions too fast. |
| `503` | Waited too long for a free slot (`queue_timeout`), or egress is not enforced. |

The full list is in [Error codes](errors.md).

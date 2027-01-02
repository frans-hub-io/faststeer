# Live view

The live view shows a session's browser in the web interface as a stream of screenshots, so you can watch a test or an
agent while it runs. It is for watching: the viewer cannot click or type.

Open the session in the web interface (`/sessions/{id}`; the `view` URL of a created session points there). A picker
lists the browser's tabs, and you choose which one to watch.

## Who can watch

- The owner of a session can always watch it.
- Other members need `sessions:watch` in the session's team (the `lead` role has it). The tab list shows them only the
  origin of each tab's URL, not the full address.
- A holder of a session token is not a viewer. The live view uses sign-in or an API credential.

## What is available

| Session | Live view |
|---|---|
| CDP | Yes. |
| Playwright, Chromium | Yes, when `config.playwright.liveView` is on (the default). |
| Playwright, Firefox and WebKit | No. |

## Settings

```yaml
config:
  liveView:
    maxFps: 5
    quality: 60
    maxWidth: 1280
    maxHeight: 800
    maxViewersPerSession: 5
    maxViewersPerUser: 10
```

| Key | Default | Ceiling |
|---|---|---|
| `maxFps` | 5 | 15 |
| `quality` (JPEG, 1 to 100) | 60 | 100 |
| `maxWidth` | 1280 | 1920 |
| `maxHeight` | 800 | 1080 |
| `maxViewersPerSession` | 5 | 20 |
| `maxViewersPerUser` | 10 | 50 |

A slow viewer drops frames instead of making the browser wait. Viewers above the limits get `429`.

A frame must be a JPEG no larger than twice the size the broker asked for; anything else is dropped. The view attaches
to one tab at a time and gives a tab 15 seconds to answer.

## Audit and metrics

Each viewing is audited (`session.view.start`, `session.view.end`) and counted in `faststeer_live_view_viewers` and in
`faststeer_proxy_connections_active{kind="live_view"}`.

## Programmatic access

`GET /api/v1/sessions/{id}/screencast` is a WebSocket that sends the tab list, frames and an `ended` message when the
session ends. See the [API reference](api.md#get-apiv1sessionsidscreencast). The web interface is its client.

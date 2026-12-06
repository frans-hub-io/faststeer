# MCP

FastSteer is a Model Context Protocol server. An agent that speaks MCP can create a browser session, hand its
WebSocket URL to a CDP tool, and end the session, with the same permissions and quotas as the REST API.

- Endpoint: `POST /mcp` (Streamable HTTP, stateless, JSON answers). `GET /mcp` is part of the transport and has no
  server stream in stateless mode.
- Authentication: the same bearer tokens as the REST API.
- `Origin`, when present, must be an allowed origin, and the `Host` must be in `config.server.allowedHosts`.
- The request body is limited to 256 KiB.

A client configuration looks like this (the exact keys depend on the client):

```json
{
  "mcpServers": {
    "faststeer": {
      "url": "https://faststeer.example.com/mcp",
      "headers": { "Authorization": "Bearer ${FASTSTEER_TOKEN}" }
    }
  }
}
```

## Tools

| Tool | Input | Output |
|---|---|---|
| `list_browsers` | none | The Playwright versions, the CDP browser and its version, and the teams you may create sessions in. |
| `create_session` | `team` (optional), `ttlSeconds` (optional, at most the team's maximum), `ref` (optional), `labels` (optional) | `sessionId`, `cdpWebSocketUrl`, `viewUrl`, `expiresAt` |
| `list_sessions` | `team` (optional), `mine` (optional), `limit` (optional, 1 to 50, default 50) | `items`: the sessions, newest first |
| `get_session` | `sessionId` | One session. |
| `end_session` | `sessionId` | `{"ended": true}` |

`create_session` starts a Chromium session for CDP clients and waits until it is ready. `cdpWebSocketUrl` carries the
session token in its path, so treat it as a secret: pass it to the CDP tool and do not print it.

`list_browsers` and `list_sessions` and `get_session` are read-only tools. `create_session` and `end_session` change
state, so a client that asks for confirmation before such calls will ask here.

Each tool is allowed exactly like its REST route: `create_session` needs `sessions:create` in the team,
`list_sessions` and `get_session` need `sessions:read`, and `end_session` follows the rules for ending a session.
Quotas, queues and limits apply as they do for REST.

## Errors

A refused call is a JSON-RPC error whose `data.code` is one of the [error codes](errors.md), for example
`team_required` (with the list of your teams in the details), `queue_full` or `forbidden`.

## Typical use with a browser agent

1. The agent calls `create_session`.
2. The agent passes `cdpWebSocketUrl` to its browser tool (Playwright MCP `--cdp-endpoint`, browser-use `cdp_url`).
3. When the work is done the agent calls `end_session`. If it forgets, the idle lifetime ends the session.

The field names and types of every tool are also in the [API reference](api.md#post-mcp).

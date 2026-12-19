# MCP server

FastSteer serves the [Model Context Protocol](https://modelcontextprotocol.io/) at `/mcp`, on the same address as its
API. An agent that speaks MCP (GitHub Copilot in VS Code, Claude Code, Cursor or your own agent) can create a browser
session, hand its WebSocket URL to a browser tool, inspect sessions and end them, with the same permissions, quotas
and audit as the REST API. FastSteer itself calls no AI service.

The tools manage sessions; they do not click or type. Pair them with a browser tool that speaks the Chrome DevTools
Protocol, such as [Playwright MCP](clients.md#playwright-mcp) or browser-use, and give it the `cdpWebSocketUrl` that
`create_session` returns.

## The endpoint

| | |
|---|---|
| URL | `https://<FastSteer host>/mcp`, for example `https://faststeer.example.com/mcp` |
| Transport | Streamable HTTP, stateless (no session id), JSON answers. `POST /mcp` carries the calls; `GET /mcp` is part of the transport and has no server stream in stateless mode. |
| Authentication | The API's: static tokens, managed API tokens and, with `oidc.apiAudience`, OIDC access tokens, as `Authorization: Bearer <token>` |
| Host and origin | The `Host` must be in `config.server.allowedHosts`; an `Origin`, when sent, must be the public URL's origin or one of `config.server.allowedOrigins` |
| Request body | At most 256 KiB (413 `payload_too_large`) |
| Switch | Always on: the endpoint grants nothing beyond what the same token can do through the REST API |

## Connect a client

Give each agent its own token with the smallest role that fits: `user` in one team to create and end its own
sessions, `viewer` to only look. Signed-in users create managed API tokens on the **API tokens** page of the web
interface; for automation without sign-in, add a static token (see [Teams and quotas](teams.md#sign-in-and-tokens)).
The examples read it from the environment variable `FASTSTEER_TOKEN`.

### VS Code and GitHub Copilot

`.vscode/mcp.json` in your repository; VS Code asks for the token once and keeps it in its secret storage:

```json
{
  "inputs": [
    {
      "type": "promptString",
      "id": "faststeer-token",
      "description": "FastSteer API token",
      "password": true
    }
  ],
  "servers": {
    "faststeer": {
      "type": "http",
      "url": "https://faststeer.example.com/mcp",
      "headers": {
        "Authorization": "Bearer ${input:faststeer-token}"
      }
    }
  }
}
```

### Claude Code

```sh
claude mcp add --transport http faststeer https://faststeer.example.com/mcp \
  --header "Authorization: Bearer $FASTSTEER_TOKEN"
```

or, shared with the team in `.mcp.json` at the repository root (the variable is read from each user's environment):

```json
{
  "mcpServers": {
    "faststeer": {
      "type": "http",
      "url": "https://faststeer.example.com/mcp",
      "headers": {
        "Authorization": "Bearer ${FASTSTEER_TOKEN}"
      }
    }
  }
}
```

### Cursor

`.cursor/mcp.json` in the project (or `~/.cursor/mcp.json` for all projects):

```json
{
  "mcpServers": {
    "faststeer": {
      "url": "https://faststeer.example.com/mcp",
      "headers": {
        "Authorization": "Bearer ${env:FASTSTEER_TOKEN}"
      }
    }
  }
}
```

### Any other client

Any client that speaks Streamable HTTP and can send an `Authorization` header works. A quick check with curl:

```sh
curl -sS https://faststeer.example.com/mcp \
  -H "Authorization: Bearer $FASTSTEER_TOKEN" \
  -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}'
```

From code, the official SDKs connect the same way, for example in TypeScript:

```js
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

const transport = new StreamableHTTPClientTransport(new URL('https://faststeer.example.com/mcp'), {
  requestInit: { headers: { Authorization: `Bearer ${process.env.FASTSTEER_TOKEN}` } },
});
const client = new Client({ name: 'my-agent', version: '1.0.0' });
await client.connect(transport);
const { structuredContent: session } = await client.callTool({ name: 'create_session', arguments: { team: 'web' } });
```

## Tools

Each tool runs the same code as its REST route, so it needs exactly that route's permission in the team and obeys the
same quotas, queues and limits. Results are JSON objects (`structuredContent`). `list_browsers`, `list_sessions` and
`get_session` are read-only; `create_session` and `end_session` change state, so a client that asks before such calls
asks here. `end_session` is also marked destructive (`destructiveHint`), so clients that confirm only destructive calls
ask before it.

| Tool | Does | Permission | REST equivalent |
|---|---|---|---|
| `list_browsers` | The Playwright versions, the CDP browser and its version, and the teams you may create sessions in | any valid token | `GET /api/v1/info` |
| `create_session` | Start a Chromium session for CDP clients and wait until it is ready | `sessions:create` in the team | `POST /api/v1/sessions` with `kind: cdp`, `wait: true` |
| `list_sessions` | Sessions of the teams you may read, newest first | `sessions:read` | `GET /api/v1/sessions` |
| `get_session` | One session | `sessions:read`, or its owner | `GET /api/v1/sessions/{id}` |
| `end_session` | End a session | its owner, or `sessions:end` in the team | `DELETE /api/v1/sessions/{id}` |

Unknown arguments are refused with `bad_request`. Every tool also lists its JSON Schema in `tools/list`.

### `list_browsers`

No arguments.

```json
{"playwright": ["1.65"], "cdp": {"browser": "chromium", "version": "159"}, "teams": ["web"]}
```

### `create_session`

| Argument | Type | Required | Meaning |
|---|---|---|---|
| `team` | string | when you may create sessions in more than one team | The team the session counts against |
| `ttlSeconds` | integer | no | Maximum lifetime in seconds, at most the team's maximum |
| `ref` | string | no | Your reference: 1 to 64 of `A-Z a-z 0-9 . _ -` |
| `labels` | object of strings | no | Labels; keys from the team's allowed user labels |

```json
{"team": "web", "ttlSeconds": 900, "ref": "checkout-review"}
```

```json
{
  "sessionId": "<session id>",
  "cdpWebSocketUrl": "wss://faststeer.example.com/cdp/<session id>/t/<session token>/devtools/browser",
  "viewUrl": "https://faststeer.example.com/sessions/<session id>",
  "expiresAt": "2026-12-19T10:15:00Z"
}
```

The call returns when the browser is ready, or fails when the team's queue does not admit the session within the
queue wait (120 seconds by default). Set your client's tool timeout above that. `cdpWebSocketUrl` carries the session
token in its path: it is the only credential the browser tool needs, so treat it as a secret, pass it on and do not
print it. FastSteer never writes it to its logs or audit.

### `list_sessions`

| Argument | Type | Required | Meaning |
|---|---|---|---|
| `team` | string | no | Only this team |
| `mine` | boolean | no | Only your own sessions |
| `limit` | integer | no | 1 to 50, default 50 |

```json
{"mine": true, "limit": 10}
```

The answer is `{"items": [...]}` with one [session](api.md#sessionview) per item, as in the REST API. Sessions waiting
in a queue are not listed.

### `get_session`

| Argument | Type | Required | Meaning |
|---|---|---|---|
| `sessionId` | string | yes | Session id |

```json
{"sessionId": "<session id>"}
```

The answer is one [session](api.md#sessionview): state, team, owner, browser, lifetimes, `ref` and labels.

### `end_session`

| Argument | Type | Required | Meaning |
|---|---|---|---|
| `sessionId` | string | yes | Session id |

```json
{"sessionId": "<session id>"}
```

The answer is `{"ended": true}`, once the end is recorded: from then on `get_session` shows the session as `ending`
until its pod is gone a few seconds later, and then as `ended`. Ending a session that has already ended answers the
same. When its owner ends a session, its end reason is `ended_by_user`.

## Errors

A refused call is a JSON-RPC error whose `data.code` is one of the [error codes](errors.md), with `data.details` where
the REST API has them, for example:

| `data.code` | When |
|---|---|
| `bad_request` | An unknown or invalid argument, such as `limit: 51` or a `ttlSeconds` above the team's maximum |
| `team_required` | You may create sessions in several teams and named none; `details` lists them |
| `forbidden` | The token lacks the permission in that team, or the session is not yours to end |
| `not_found` | No such session, or one you may not see |
| `queue_full`, `queue_timeout` | The team is at its limit and its queue is full or did not admit you in time |

Messages never contain a session token.

## Limits and audit

- One request body is at most 256 KiB; `list_sessions` returns at most 50 sessions.
- Quotas, queues, lifetimes and egress are the team's, as for every other session (see [Teams and quotas](teams.md)
  and [Limits](limits.md)).
- Sessions created through MCP are audited like REST sessions (`session.create`, `session.end`) under the token's name;
  refused calls are logged with the tool name and the error code.
- Idle and maximum lifetimes end a session the agent forgets to end.

## Typical use with a browser agent

1. The agent calls `create_session`, naming the team if it has several.
2. It passes `cdpWebSocketUrl` to its browser tool: Playwright MCP `--cdp-endpoint`, browser-use `cdp_url`, or
   Playwright `connectOverCDP`.
3. When the work is done it calls `end_session`.

For example, ask the agent: "Open a FastSteer browser in team web, check that the sign-up form on
`https://staging.example.com` shows an error for an empty email, then end the session." The agent calls
`create_session`, starts Playwright MCP with the returned URL, does the check and calls `end_session`.

## Good practice

- Give each agent its own token with the smallest role and an expiry, and revoke it when it is no longer needed.
- Keep tokens out of repositories: use the client's secret prompt or an environment variable as above.
- Put agents in a team of their own, so that their quota, lifetimes and [egress](egress.md) are separate from your
  test pipelines.
- Expose `/mcp` only where the API is exposed; it is part of the same route set.

The field names and types of every tool are also in the [API reference](api.md#post-mcp).

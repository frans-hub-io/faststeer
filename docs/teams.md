# Teams and quotas

![FastSteer teams: sessions in use against the quota, browsers, lifetimes and egress of each team](assets/screens/teams.webp)

A team is the unit of quota, policy and network rules. Define teams in the chart values:

```yaml
config:
  defaults:
    maxSessions: 10
    maxSessionsPerUser: 20
    queue:
      maxLength: 100
      maxWaitSeconds: 120
    ttl:
      idleDefaultSeconds: 300
      maxDefaultSeconds: 3600
teams:
  - name: web
    maxSessions: 20
    browsers: [chromium, firefox]
    userLabels: [pipeline]
    egress:
      internet: true
  - name: agents
    maxSessions: 5
    kinds: [cdp]
    ttl:
      maxMaxSeconds: 900
    egress:
      internet: false
      allow:
        - fqdn: api.example.com
          ports: [443]
```

A team takes every field it leaves out from `config.defaults`, and `defaults` from built-in values. Team names are
DNS labels of 1 to 30 characters.

## Settings

| Key | Meaning |
|---|---|
| `maxSessions` | Hard limit of concurrent sessions in the team, across all replicas. |
| `maxSessionsPerUser` | Soft limit per user. Over it, `429 user_limit`. |
| `queue.maxLength`, `queue.maxWaitSeconds` | How many requests may wait for a slot and for how long. |
| `ttl.idleDefaultSeconds`, `ttl.idleMaxSeconds` | Idle lifetime: the default, and the most a client may ask for. |
| `ttl.maxDefaultSeconds`, `ttl.maxMaxSeconds` | Maximum lifetime: the default, and the most a client may ask for. |
| `kinds` | `playwright`, `cdp` or both. |
| `browsers` | `chromium`, `firefox`, `webkit`. |
| `resources` | CPU, memory and ephemeral-storage requests and limits of the browser container. See [Sizing](sizing.md). |
| `allowClientProxy` | Whether clients may set a proxy for the browser. Off by default. |
| `allowExposeNetwork`, `exposeNetworkPatterns` | Playwright `exposeNetwork`. See [Playwright](playwright.md#exposenetwork). |
| `userLabels` | Label keys that clients may set on their sessions. |
| `runtimeClassName`, `priorityClassName`, `nodeSelector`, `tolerations` | Scheduling of the team's session pods. `runtimeClassName` also selects a sandboxed runtime, which we recommend for untrusted pages; see [Security model](security-model.md#session-isolation). |
| `fastproofProject` | The [FastProof](fastproof.md) project that receives this team's signals. |
| `egress` | Network rules. See [Egress and CNIs](egress.md). |

Clients can lower lifetimes below the defaults and can never raise them above the ceilings.

## The queue

When a team is at `maxSessions`, a new request waits in a first-in-first-out queue on the replica that received it.
It starts when a slot frees up. A request that waits longer than `queue.maxWaitSeconds` gets `503 queue_timeout` with
a `Retry-After` header. When the queue holds `queue.maxLength` requests, the next one gets `429 queue_full`. The
metrics `faststeer_queue_length` and `faststeer_queue_wait_seconds` show both.

The slot count is held in the Kubernetes API (one lease per slot), so the limit is exact across replicas.

## Who may do what

Permissions are granted per team through roles.

| Permission | Allows |
|---|---|
| `sessions:read` | List and read sessions of the team. |
| `sessions:create` | Create sessions. |
| `sessions:end` | End and rotate the token of another member's session. |
| `sessions:watch` | Watch another member's [live view](live-view.md). |
| `audit:read` | Query the audit log, where a queryable store exists. |
| `settings:read` | See egress, pre-pull and limits in `GET /api/v1/info`. |

Built-in roles: `viewer` (read), `user` (read, create, manage own tokens), `lead` (user plus end, watch and audit)
and `admin` (everything). The owner of a session can always read, end and watch it.

Bind roles to people and groups in `access.bindings`:

```yaml
access:
  bindings:
    - subject: group:qa
      role: user
      scopes: [web]
    - subject: group:qa-leads
      role: lead
      scopes: [web, agents]
```

`access.roles` defines additional roles. A caller who may create sessions in more than one team must name the team
(`X-FastSteer-Team`, or `team` in the request); otherwise the answer is `400 team_required` listing the choices.

## Sign-in and tokens

- **OIDC.** Set `oidc.enabled`, the issuer, client id and a Secret with the client secret. People sign in to the web
  interface; scripts can use OIDC access tokens when `oidc.apiAudience` is set. `oidc.groupsClaim` names the claim
  that holds group names for `access.bindings`. Without OIDC the web interface shows a page that explains this instead
  of the sign-in, and `GET /auth/login` from a script answers `404 sso_disabled`.
- **Managed API tokens.** Signed-in users create tokens in the web interface, for CI jobs and agents.
- **Static tokens.** `tokens.static` takes entries of the form `<name>:<role>:sha256:<hex digest>` (or
  `tokens.existingSecret` with the same lines). Use them for bootstrap and automation, and rotate them. The broker
  reads them when it starts: a change to `tokens.static` rolls the broker on `helm upgrade`, while after a change to
  `tokens.existingSecret` you restart it yourself (`kubectl -n faststeer rollout restart deploy/faststeer`). A removed
  token is accepted until the rollout has finished; see [Rotate secrets](upgrade.md#rotate-secrets).

## Usage

`GET /api/v1/teams` returns each team's usage against its limits, and the web interface shows the same on its Teams
page. The metrics `faststeer_slots_in_use` and `faststeer_team_limit` give you the same numbers for alerting.

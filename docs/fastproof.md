# FastProof integration

[FastProof](https://franshub.io/) is the test reporting product of the same family. FastSteer can tell it when a
browser died under a test, so that the failed attempt shows the infrastructure cause instead of an unexplained
timeout.

## What is sent

When a session that carried a `traceparent` header ends for one of these reasons, the broker pushes one signal to
FastProof:

| End reason | Signal `kind` |
|---|---|
| `crashed` | `session_crashed` |
| `oom_killed` | `browser_oom` |
| `startup_timeout` | `startup_timeout` |
| `node_lost` | `node_lost` |
| `evicted` | `evicted` |

The signal has `source: "grid"`, the trace id from the `traceparent`, the end time and a small `detail` object
(session id, team, kind, browser, version, reason, node and ref). It never holds URLs, tokens, owners or labels.
Sessions without a `traceparent`, normal ends and teams without a FastProof project send nothing.

Send `traceparent` from your test runner. Playwright clients can set it in the connection headers, and the REST API
takes it as a header on `POST /api/v1/sessions`.

## Configure

```yaml
fastproof:
  url: https://fastproof.example.com
  existingSecret: faststeer-fastproof
  secretKey: token
config:
  defaults:
    fastproofProject: browsers
teams:
  - name: web
    fastproofProject: web-e2e
```

The Secret holds an API token of FastProof that may write launches. The broker reads it on every push, so a rotated
Secret takes effect without a restart. `fastproof.url` without `existingSecret` is refused by the chart.

The URL must use `https`. The token is sent with every signal, so the broker refuses to start with an `http` URL
unless the host is loopback or you set `config.fastproof.allowInsecure: true`. Use that setting only on a network you
trust.

## Delivery

The session path never waits for FastProof. Signals are queued (up to 100), pushed up to four at a time, and retried
three times over about a minute on network errors, `429` and `5xx`. If the queue is full, the signal is dropped.
`faststeer_fastproof_signals_total{result}` counts `sent`, `rejected` (FastProof refused it, for example as a
duplicate), `failed` and `dropped`. When several replicas see the same end, FastProof receives identical signals and
refuses the copies.

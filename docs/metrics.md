# Metrics and dashboard

The broker serves Prometheus metrics at `/metrics` on its metrics port (9090 by default), together with `/healthz` and
`/readyz`. The chart's NetworkPolicy opens the port to the namespace in `networkPolicy.broker.metricsFrom` (by
default `monitoring`). Labels are bounded: team, kind, browser, version, reason and a few more. Users, session ids,
refs and URLs never appear as labels.

## Metrics

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `faststeer_sessions_active` | gauge | team, kind, browser, version, state | Sessions that have a pod, by state. |
| `faststeer_sessions_started_total` | counter | team, kind, browser, version | Sessions that became ready. |
| `faststeer_sessions_ended_total` | counter | team, kind, reason | Sessions that ended, by end reason. |
| `faststeer_session_start_seconds` | histogram | kind, version, warm | Time from create to ready. |
| `faststeer_session_duration_seconds` | histogram | team, kind | Session lifetime. |
| `faststeer_queue_length` | gauge | team | Requests waiting for a slot on this replica. |
| `faststeer_queue_wait_seconds` | histogram | team, result | Time requests waited for a slot (`admitted`, `timeout`, `cancelled`). |
| `faststeer_admission_refused_total` | counter | team, reason | Requests refused before a pod was created. |
| `faststeer_playwright_requests_total` | counter | version, result | Playwright connects by client version, including `unsupported` and `unknown`. |
| `faststeer_proxy_connections_active` | gauge | kind | Open proxied connections (`playwright`, `cdp_browser`, `cdp_page`, `live_view`). |
| `faststeer_proxy_bytes_total` | counter | kind, direction | Bytes between clients and browsers (`to_browser`, `to_client`). |
| `faststeer_cdp_blocked_total` | counter | method | CDP commands blocked by policy. |
| `faststeer_session_token_failures_total` | counter | route | Failed session token checks. |
| `faststeer_live_view_viewers` | gauge | | Open live views on this replica. |
| `faststeer_kube_requests_total` | counter | verb, resource, result | Kubernetes API requests. |
| `faststeer_reaper_actions_total` | counter | reason | Sessions and leases cleaned up by the reaper. |
| `faststeer_slots_in_use` | gauge | team | Slot leases held per team. |
| `faststeer_team_limit` | gauge | team | Configured session limit per team. |
| `faststeer_egress_enforced` | gauge | | Egress probe: 1 enforced, 0 not enforced, -1 unknown. |
| `faststeer_prepull_nodes_ready` | gauge | image | Nodes where the image is pre-pulled. |
| `faststeer_warm_pods` | gauge | image, state | Warm pods by state. |
| `faststeer_fastproof_signals_total` | counter | result | Signals pushed to FastProof (`sent`, `rejected`, `failed`, `dropped`). |
| `faststeer_build_info` | gauge | version | Always 1; the label carries the version. |

The broker also exports the HTTP metrics of the platform it is built on (`http_requests_total`,
`http_request_duration_seconds`).

Queue length and live viewers are per replica; sum them over replicas.

## Dashboard

`deploy/grafana/faststeer-dashboard.json` is a Grafana dashboard for these metrics, with rows for the overview,
sessions, queue and admission, proxy and live view, and the cluster (pre-pulled images, warm pods, reaper, egress
probe, FastProof signals, broker CPU and memory).

Two ways to load it:

- Import the JSON file in Grafana.
- Let the chart create a ConfigMap that a Grafana sidecar picks up:

```yaml
metrics:
  dashboard:
    configMap: true
    namespace: monitoring
    labels:
      grafana_dashboard: "1"
```

## Alerts worth having

| Condition | Why |
|---|---|
| `faststeer_egress_enforced != 1` | New sessions are being refused, or enforcement is not verified. |
| `faststeer_slots_in_use / faststeer_team_limit` close to 1 for a long time | A team needs more slots, or sessions leak. |
| `faststeer_queue_length > 0` for minutes | Requests are waiting for capacity. |
| `rate(faststeer_sessions_ended_total{reason=~"crashed\|oom_killed\|startup_failed\|image_pull\|unschedulable"}[15m]) > 0` | Browsers fail to start or run. Raise memory limits, or fix images and scheduling. |
| `faststeer_prepull_nodes_ready` below the number of nodes | Starts will wait for image pulls. |
| `rate(faststeer_session_token_failures_total[5m])` high | Someone is guessing tokens. |

## Traces and logs

Set `otel.endpoint` to send OTLP traces and logs (the standard `OTEL_EXPORTER_OTLP_*` variables also work through
`extraEnv`). Logs are JSON by default (`config.server.logFormat`); `logLevel` sets the filter.

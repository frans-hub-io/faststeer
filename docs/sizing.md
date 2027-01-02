# Sizing

Three things decide how much cluster FastSteer needs: how many sessions run at once, what each session requests, and
how many idle pods you keep warm.

## Session pods

Each browser container asks for this by default (`config.defaults.resources`, or `resources` in a team):

| | CPU | Memory | Ephemeral storage |
|---|---|---|---|
| Request | 250m | 384Mi | |
| Limit | 2 | 1Gi | 1Gi |

The pod also has a `/tmp` volume of up to 512Mi on disk and a `/dev/shm` volume of up to 256Mi in memory
(`config.sessions.emptyDir`). The scheduler places pods by their requests, so these are the numbers that decide how
many sessions fit on a node.

```yaml
teams:
  - name: web
    maxSessions: 20
    resources:
      requests: { cpu: 500m, memory: 768Mi }
      limits: { cpu: "2", memory: 2Gi }
```

Watch `faststeer_sessions_ended_total{reason="oom_killed"}` and raise the memory limit for the team when it grows.
Heavy pages need more than 1Gi; many short sessions on light pages need less.

## Capacity

The most sessions that can exist is the sum of `maxSessions` over all teams (and `config.sessions.maxTotal` as a soft
global limit, 0 meaning none). Cluster capacity for sessions at peak is

```
peak requests = sum of maxSessions x request per session   (+ warm pool)
```

For example, three teams with 20, 10 and 5 sessions at the default request come to 35 x (250m, 384Mi), about 9 CPUs
and 13 GiB of requests. Leave headroom for node overhead and for sessions that burst up to their limits. Limits can
exceed requests, so keep the nodes' total limits in view if memory is tight.

Put a ResourceQuota on the sessions namespace as a second guard (`sessions.resourceQuota`); leave room for up to four
short-lived egress probe pods (see [Egress and CNIs](egress.md#verify-enforcement)).

```yaml
sessions:
  resourceQuota:
    enabled: true
    hard:
      pods: "50"
      requests.cpu: "20"
      requests.memory: 40Gi
```

## Warm pool

A warm pool trades constant resources for faster starts. A pool of N pods for an image holds N times the session
request all the time. Start with 1 or 2 for the image your CI uses most, watch `faststeer_session_start_seconds` by
`warm`, and add more only if cold starts still show up in the p95. See [Concepts](concepts.md#warm-pool).

Cold start time is mostly the image pull. The pre-pull DaemonSet (on by default) keeps images on every node, so keep
it on and check `faststeer_prepull_nodes_ready`.

## Broker replicas

The chart's default is one broker replica with 100m and 128Mi requested and 1 CPU and 512Mi as limits. The broker
copies bytes for Playwright sessions and reads each CDP command, so its CPU follows traffic more than session count.

- Use two or more replicas (`replicaCount`) for availability: the chart adds a PodDisruptionBudget and you can spread
  the pods with `topologySpreadConstraints`. State lives in the Kubernetes API, so any replica can serve any request.
- Add replicas, or raise the CPU limit, when broker CPU stays high in the dashboard's Cluster row.
- Session creation is rate limited per principal per replica (`config.limits.createsPerSecond`, burst
  `createsBurst`). A CI that starts hundreds of browsers at once should have its teams' queues sized for that burst
  (`queue.maxLength`, `queue.maxWaitSeconds`).
- Every session creates a pod and a slot Lease, so the Kubernetes API server sees load proportional to session churn.
  Check `faststeer_kube_requests_total` if your API server is small.

### Broker memory

The broker holds messages of CDP clients, live view frames and `/json` answers whole, and keeps them together within
`config.limits.messageMemoryBytes`. The chart sets it to three eighths of `resources.limits.memory` unless you set it
yourself: 192 MiB for the default limit of 512Mi. What browsers send, and all Playwright traffic, is passed on piece by
piece and does not count.

| Memory limit | Message memory | One team | One session |
|---|---|---|---|
| 256Mi | 96 MiB | 48 MiB | 16 MiB |
| 512Mi (default) | 192 MiB | 96 MiB | 32 MiB |
| 1Gi | 384 MiB | 192 MiB | 64 MiB |

With the defaults 6 clients can send a message of 16 MiB at the same moment in one team, and 12 in all teams
together; the next one waits. Clients that upload large files over CDP at the same time need a higher memory limit.

The rest of the limit is for the broker itself and its connections. Plan 0.6 MiB for a connection whose client does not
read, with the buffers of the kernel; other connections take much less. The kernel holds about 0.5 MiB at most for each
direction on each side, so a connection that is stuck both ways can take about 2 MiB. The chart refuses a message
memory above three quarters of the memory limit, and one that has no room for two of the largest client messages.

## Timeouts

`config.sessions.startupTimeoutSeconds` (default 60) is how long a pod has to become ready. Raise it if your nodes pull
images slowly. Make sure the ingress or gateway in front of the broker allows WebSocket connections that stay quiet for
as long as your idle tests do.

# Egress and CNIs

Session pods run untrusted pages, so the chart renders the network boundary for you. Enforcement needs a CNI that
implements NetworkPolicy. With `egress.verify: required` (the default) the broker refuses new sessions until its own
probe pod confirms that the Kubernetes API, the cloud metadata addresses and your own `egress.probeTargets` are
unreachable from a session pod.

## What the chart renders

| Object | Selects | Grants |
|---|---|---|
| `<fullname>-sessions` NetworkPolicy | every session pod of the installation | ingress from broker pods on the browser ports, egress to cluster DNS |
| `<fullname>-t-<team>` NetworkPolicy, one per team with rules | pods labelled with that team | the public internet minus private ranges when `internet` is true, plus the team's `allow` rules |
| `<fullname>-t-<team>-fqdn` CiliumNetworkPolicy, opt-in | pods labelled with that team | the host names of `allow` entries with `fqdn`, and denies the private ranges to them |
| `<fullname>-broker` NetworkPolicy | broker pods | the API port from `ingressFrom`, the metrics port from `metricsFrom` |
| `<fullname>-broker` CiliumNetworkPolicy, opt-in | broker pods | the API port from `networkPolicy.broker.fromEntities` |

A session pod that belongs to no team (an unclaimed warm pod) gets DNS only.

## Verify enforcement

The probe is a short-lived pod in the sessions namespace. It runs the broker image as `faststeer probe-egress` with
user 65532, the restricted security context and the session labels. The broker starts one probe under the base policy
and one for every team that has a policy, with that team's label, so the probe is subject to exactly the rules the
team's sessions get. Each probe tries to connect to the Kubernetes API Service, the cloud metadata addresses
(`169.254.169.254` and Azure's `168.63.129.16`) and every `egress.probeTargets` entry, and must reach the cluster DNS. The broker reports the result per team: a team whose
rules let the probe reach a target (for example an `allow` entry for `10.0.0.0/8`, or an emptied `deniedCIDRs`) is
reported as not enforced and its sessions are refused with `egress_not_enforced`, while other teams keep working.

The probe also tries the kubelet port of its own node and the address of the broker pod. If one of them answers, the
broker logs a warning with the address and goes on, because some CNIs keep the way from a pod to its own node open
whatever the policy says. Nothing else is tried: the probe does not know the other nodes, pods and Services of the
cluster, so list their ranges (see [Denied ranges](#denied-ranges)) or name examples in `egress.probeTargets`.

Probe pods do not use session slots or team quotas, but they are real pods in the sessions namespace. Leave room for
up to four extra probe pods at a time (each requests 100m CPU and 64Mi memory) when you set
`sessions.resourceQuota.hard` or a namespace quota of your own.

`FASTSTEER_EGRESS_PROBE_CONTROL` (set it with `extraEnv`) is a comma-separated list of `host:port` targets that
sessions are expected to reach. The probe uses them as its positive control when the cluster resolver cannot be used
for that purpose, for example when a node-local DNS cache is in the way.

Admission policies of the cluster apply to the probe pod like to any other pod. If one requires container probes or
other fields the probe pod does not set, exempt pods labelled `faststeer.franshub.io/probe: "true"` or use
`egress.verify: off` and verify enforcement another way.

## Team rules

```yaml
networkPolicy:
  sessions:
    clusterCIDRs: [198.51.100.0/24]
    serviceCIDRs: [203.0.113.0/24]
teams:
  - name: web
    egress:
      internet: true
      allow:
        - cidr: 198.51.100.0/24
          ports: [443]
  - name: agents
    egress:
      internet: false
      allow:
        - namespace: tools
          podSelector:
            app: mock-api
          ports: [8080]
```

- `internet` defaults to `networkPolicy.sessions.egress.internet` (true). The internet rule always excludes the
  ranges in `networkPolicy.sessions.deniedCIDRs` (IPv4) and `deniedCIDRsV6`, and the cluster, service and node ranges
  you list.
- An `allow` entry has exactly one of `cidr`, `namespace` (with an optional `podSelector`) or `fqdn`. Empty `ports`
  means every port. Allow rules are exceptions to the deny list: they are not subject to it.
- Some CNIs match in-cluster destinations only through selectors. Use `namespace` and `podSelector` for anything
  inside the cluster, and `cidr` for addresses outside it.

## Denied ranges

The defaults cover the private and special ranges and the cloud metadata addresses. The ranges of your cluster come on top.

| Family | Ranges |
|---|---|
| IPv4 | `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `168.63.129.16/32` (Azure platform address), `169.254.0.0/16` (link-local, cloud metadata), `172.16.0.0/12`, `192.0.0.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `224.0.0.0/4`, `240.0.0.0/4` |
| IPv6 | `::/128`, `::1/128`, `::/96` (IPv4-compatible), `::ffff:0:0/96` (IPv4-mapped), `::ffff:0:0:0/96` (IPv4-translated), `64:ff9b::/96` and `64:ff9b:1::/48` (NAT64), `100::/64`, `2001::/32`, `2002::/16`, `fc00::/7`, `fe80::/10`, `fec0::/10`, `ff00::/8` |

Both lists are values. If you override one, keep the entries you still need; Helm replaces lists instead of merging
them. Entries of the other family put in `deniedCIDRs`, `clusterCIDRs`, `serviceCIDRs` or `nodeCIDRs` are sorted into
the matching rule, so each address family gets its own `ipBlock` and the IPv4 rule never carries an IPv6 `except`.

Pod and Service ranges differ per cluster, so the chart cannot know them. List them in `clusterCIDRs` and
`serviceCIDRs`. List `nodeCIDRs` too when node addresses are public, otherwise the kubelet port on them is reachable
through the internet rule. The install notes remind you when all three are empty.

IPv6 is off by default, which blocks all IPv6 egress. With `networkPolicy.sessions.ipv6: true` the chart renders a
`::/0` rule and requires at least one IPv6 range each in `clusterCIDRs`, `serviceCIDRs` and `nodeCIDRs`, because IPv6
addresses of nodes are normally public.

The broker reaches each session pod on its browser ports only. `networkPolicy.sessions.ports` and
`networkPolicy.sessions.cdpPort` name the ports the session policy opens to the broker; leave them at the defaults
unless you change the images.

## DNS

Every session can resolve names through the cluster DNS, also in a team with `internet: false`. The cluster DNS asks the
name servers of the internet, so a page can send small amounts of data out in the names it looks up, and it can find
out the names of Services. NetworkPolicy and the Cilium rules of the chart do not change that. Where it matters, log
or restrict the lookups of session pods in the DNS server of the cluster.

## FQDN rules with Cilium

Set `networkPolicy.cilium.enabled: true` to render CiliumNetworkPolicy objects for `fqdn` entries. Exact names use
`matchName`, names that start with `*` use `matchPattern`. The policy also lets the Cilium DNS proxy see the team's
lookups so that it can learn the addresses of allowed names. Without Cilium, an `fqdn` entry fails the install.

A wildcard needs at least two labels after it (`*.example.com`; `*.com` is refused). A name can still resolve to an
address you did not expect, so for every team with `fqdn` entries the chart also renders `egressDeny` with the denied,
cluster, service and node ranges. In Cilium a deny wins over an allow, so the team's own `cidr` allow entries inside
those ranges are carved out of the deny (an IPv6 `cidr` entry next to an `fqdn` entry is refused). Cilium CIDR rules
describe addresses outside the cluster. Pods and Services stay protected by the selector-based policies and by the
fact that the team has no rule that allows them.

## Operational notes

- With NodeLocal DNSCache, pods resolve through a link-local address such as `169.254.20.10`, which the denied
  ranges block. Set `networkPolicy.sessions.dns.nodeLocalCache: true` (address in
  `networkPolicy.sessions.dns.nodeLocalAddress`, default `169.254.20.10`) to allow that single address on port 53,
  UDP and TCP, in the session policy. With Cilium FQDN rules the address is also carved out of the deny list. Without
  it the egress probe fails closed and sessions are refused. If your cache needs another arrangement, set
  `FASTSTEER_EGRESS_PROBE_CONTROL` to a target that sessions may reach.
- Host-to-pod traffic of the kubelet (health probes) is not subject to NetworkPolicy in most CNIs, so closing the
  metrics port to everyone does not break probes. Verify this with your CNI.

## Separate sessions namespace

Set `sessions.namespace` to run session pods in their own namespace, and `sessions.createNamespace` to let the chart
create it with the Pod Security `restricted` labels. This is the recommended production layout; see
[Security model](security-model.md). The broker's Role in that namespace allows pods, leases and
DaemonSet reads only. Secrets are never granted there. A second Role in the release namespace grants read access to
the broker's own pod, which the egress probe needs when the two namespaces differ.

## Permissions

The chart renders namespaced Roles only, bound to the broker service account.

| Namespace | Resource | Verbs |
|---|---|---|
| sessions | pods | `get`, `list`, `watch`, `create`, `patch`, `delete` |
| sessions | leases | `get`, `list`, `watch`, `create`, `update`, `patch`, `delete` |
| sessions | daemonsets | `get`, `list`, `watch` |
| release | leases | `get`, `list`, `create`, `update`, `patch` |
| release | secrets, with `config.platform.store: kube` | `get`, `list`, `create`, `update`, `delete` |
| release | pods, only when the sessions namespace is separate | `get` |

RBAC alone cannot confine the broker to the session pod shape or to its own Secrets, so the chart adds a
`ValidatingAdmissionPolicy` for the broker service account; see [Security model](security-model.md).

Set `rbac.nodeRead: true` to also render a ClusterRole that reads nodes (`get`). The broker uses it to notice that the
node of a session pod is gone and to end that session early. It is off by default, so the chart creates no cluster
scoped objects unless you ask for them.

## Pre-pull

`prepull.enabled` (default true) renders the `<instance>-prepull` DaemonSet in the sessions namespace. It has one
container per configured image: every Playwright image, every server image and the CDP image, plus
`prepull.extraImages`. The broker reads the DaemonSet status as the readiness gate for new sessions.

The broker finds the DaemonSet by the labels `faststeer.franshub.io/instance` (the session instance) and
`faststeer.franshub.io/prepull: "true"`, and reads its pods through `spec.selector.matchLabels`. Containers are named
after the image key with dots turned into dashes: `playwright-1-65` for the browser image, `playwright-1-65-server`
for its server image and `cdp-chromium` for the CDP image. The broker uses these names to offer a fallback image that
is ready on every node while the configured one is not, so do not rename them. Extra images are named `extra-<n>`.

The containers do not need a shell. An init container copies a statically linked `busybox` from
`prepull.toolImage` into an `emptyDir`, and every container runs `sleep` from that volume. This works for images that
contain nothing but the application binary.

The pods use the restricted security context, no service account token, and request `1m` CPU and `8Mi` memory.
Node selector, tolerations and priority class follow `config.sessions`.

## Network plugins

Session isolation rests on NetworkPolicy, so the CNI must enforce it. kind's default CNI and some cloud defaults do
not; `egress.verify: required` then keeps sessions from starting.

| CNI | NetworkPolicy | FQDN rules | Notes |
|---|---|---|---|
| Cilium | Yes | With `networkPolicy.cilium.enabled: true` | Needed for `fqdn` entries. For its ingress or Gateway API, set `networkPolicy.broker.fromEntities: [ingress]`. |
| Calico | Yes | No | Use `cidr` and `namespace` rules. An `fqdn` entry fails the install. |
| Other CNIs | Check | No | Run the egress verification; if it reports not enforced, the CNI does not enforce the policy. |

Things that differ between CNIs and are worth checking in your cluster:

- Pod, Service and node address ranges (`clusterCIDRs`, `serviceCIDRs`, `nodeCIDRs`). The chart cannot know them.
- Where DNS runs. With NodeLocal DNSCache, see the note above.
- How the CNI treats node-originated traffic. The chart does not rely on it.
- Whether ingress or gateway controllers run in the cluster's overlay or in the host network, which decides what
  `networkPolicy.broker.ingressFrom` and `fromEntities` must name.

The repository's `tests/kind` directory contains the cluster definitions and checks that CI runs against Cilium and
Calico.

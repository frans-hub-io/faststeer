# Egress and pre-pull

Session pods run untrusted pages, so the chart renders the network boundary for you. Enforcement needs a CNI that
implements NetworkPolicy. With `egress.verify: required` (the default) the broker refuses new sessions until its own
probe pod confirms that the cluster and metadata addresses are unreachable from a session pod.

## What the chart renders

| Object | Selects | Grants |
|---|---|---|
| `<fullname>-sessions` NetworkPolicy | every session pod of the installation | ingress from broker pods on the browser ports, egress to cluster DNS |
| `<fullname>-t-<team>` NetworkPolicy, one per team with rules | pods labelled with that team | the public internet minus private ranges when `internet` is true, plus the team's `allow` rules |
| `<fullname>-t-<team>-fqdn` CiliumNetworkPolicy, opt-in | pods labelled with that team | the host names of `allow` entries with `fqdn` |

A session pod that belongs to no team (an unclaimed warm pod or the egress probe) gets DNS only.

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
  private, link-local, loopback and carrier-grade ranges in `networkPolicy.sessions.deniedCIDRs` and the cluster,
  service and node ranges you list.
- An `allow` entry has exactly one of `cidr`, `namespace` (with an optional `podSelector`) or `fqdn`. Empty `ports`
  means every port. Allow rules are exceptions to the deny list: they are not subject to it.
- Some CNIs match in-cluster destinations only through selectors. Use `namespace` and `podSelector` for anything
  inside the cluster, and `cidr` for addresses outside it.

## FQDN rules with Cilium

Set `networkPolicy.cilium.enabled: true` to render CiliumNetworkPolicy objects for `fqdn` entries. Exact names use
`matchName`, names that start with `*` use `matchPattern`. The policy also lets the Cilium DNS proxy see the team's
lookups so that it can learn the addresses of allowed names. A name that resolves to an address outside your
expectations is reachable, so list only names you control or trust. Without Cilium, an `fqdn` entry fails the install.

## Separate sessions namespace

Set `sessions.namespace` to run session pods in their own namespace, and `sessions.createNamespace` to let the chart
create it with the Pod Security `restricted` labels. The broker's Role in that namespace allows pods, leases and
DaemonSet reads only. Secrets are never granted there.

## Pre-pull

`prepull.enabled` (default true) renders the `<instance>-prepull` DaemonSet in the sessions namespace. It has one
container per configured image: every Playwright image, every server image and the CDP image, plus
`prepull.extraImages`. The broker reads the DaemonSet status as the readiness gate for new sessions.

The containers do not need a shell. An init container copies a statically linked `busybox` from
`prepull.toolImage` into an `emptyDir`, and every container runs `sleep` from that volume. This works for images that
contain nothing but the application binary.

The pods use the restricted security context, no service account token, and request `1m` CPU and `8Mi` memory.
Node selector, tolerations and priority class follow `config.sessions`.

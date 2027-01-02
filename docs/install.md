# Install

## Requirements

- Kubernetes 1.33 or newer.
- A CNI that enforces NetworkPolicy.
- Helm 3.18 or newer.

## Install with Helm

The chart is published as a signed OCI artifact, `oci://ghcr.io/frans-hub-io/charts/faststeer`. The images are on
Docker Hub (`docker.io/franshub/faststeer` and `docker.io/franshub/faststeer-playwright-server`) and mirrored to GHCR.

```sh
helm install faststeer oci://ghcr.io/frans-hub-io/charts/faststeer --version 0.1.2 \
  --namespace faststeer --create-namespace \
  --values values.yaml
```

To check the signatures before you install, see [Releases and verification](releases.md).

A minimal `values.yaml`:

```yaml
sessions:
  namespace: faststeer-sessions
  createNamespace: true
config:
  server:
    publicUrl: https://faststeer.example.com
    allowedHosts:
      - faststeer.example.com
teams:
  - name: web
    maxSessions: 10
tokens:
  existingSecret: faststeer-tokens
```

`faststeer-tokens` holds the static tokens, one `<name>:<role>:sha256:<hex digest>` line each, under the key `tokens`
(see [Teams and quotas](teams.md#sign-in-and-tokens)). The broker reads it when it starts, so restart the broker after
you change it: see [Rotate secrets](upgrade.md#rotate-secrets).

## Sessions namespace

Session pods run in a namespace of their own. Set `sessions.namespace`, and `sessions.createNamespace` to let the
chart create it with the Pod Security `restricted` labels (the installing user then needs the right to create
namespaces), or create and label it yourself. The chart's `ci/separate-namespace-values.yaml` shows the layout.

The chart refuses to render when sessions would run in the release namespace. Anyone who may create workloads or read
pods there would control every session. For a throwaway trial you can accept that with
`security.requireSeparateSessionsNamespace: false`. See [Security model](security-model.md).

## Who may change the broker's namespace

Whoever may create workloads in the release namespace can run code as the broker, so treat that right as FastSteer
administration. Keep the release namespace for FastSteer and give workload rights there only to the people and
pipelines that deploy it.

The chart renders a guard on top of that. It is part of the admission policies below and is controlled by
`security.admissionPolicy.lookalikePods`:

- Pods with the broker's labels in the release namespace are admitted only from the identities in `brokerPodCreators`.
  The default is the ReplicaSet controller's service account,
  `system:serviceaccount:kube-system:replicaset-controller`. Pods that name the broker's service account must also
  carry the broker's labels and come from those identities.
- With `brokerDeployers.users` or `brokerDeployers.groups` set, Deployments and ReplicaSets whose pods carry the
  broker's labels or run as its service account can be created or changed only by those identities. ReplicaSets are
  also accepted from the Deployment controller (`deploymentControllers`). Put the user or service account of your
  Helm or GitOps deployer there. While the lists are empty this guard is not rendered, and the chart's notes (printed
  by `helm install` and `helm status`) warn about it.

The default identities assume that the controller manager runs with per-controller service accounts
(`--use-service-account-credentials`), as kubeadm, kind and most managed distributions do. Where it creates pods as
`system:kube-controller-manager`, the guard refuses the broker's own pods. The broker Deployment then never becomes
ready, so set `brokerPodCreators` and `deploymentControllers` to that user. To find the identity, look up the `user`
of a ReplicaSet's pod creation in the API server's audit log, or install with
`security.admissionPolicy.validationActions: [Warn, Audit]` and read the warnings.

## Access to session pods

`kubectl exec`, `attach`, `port-forward`, the API server's pod proxy and ephemeral containers (`kubectl debug`) would
reach a browser without the broker's authentication and audit. The chart refuses them on session pods, including warm
and egress-probe pods (`security.admissionPolicy.sessionAccess`). For incident response, name the people or groups who
may still use them in `sessionAccess.breakGlass.users` and `.groups`. If such access does happen, the broker treats a
pod that gained an ephemeral container as tampered with and ends its session.

The chart also renders a `ValidatingAdmissionPolicy` and binding, which are cluster-scoped. The installing user needs
the right to create them, or set `security.admissionPolicy.enabled: false` and accept that the broker's pod creation is
limited only by Pod Security.

## Session seal key

The broker needs a secret key of at least 32 random bytes to seal the session pods it creates. The chart creates a
Secret named `<fullname>-seal` with a random key on first install and reuses it on every upgrade, because it looks the
Secret up in the cluster. To manage the key yourself, which you must do when you render with `helm template` or a
GitOps tool that cannot call `lookup`, create the Secret and name it:

```sh
kubectl -n faststeer create secret generic faststeer-seal \
  --from-literal=seal-key="$(head -c 48 /dev/urandom | base64)"
```

```yaml
sessionSeal:
  existingSecret: faststeer-seal
  key: seal-key
```

Only the broker mounts the key. All replicas must use the same one. Session pods created before a key was set carry no
seal and are ignored by the broker; they run until their deadline. Changing the key has the same effect on sessions
that are running.

## Behind an ingress

Set `config.server.trustedProxies` to the CIDRs from which your ingress controller or gateway connects to the broker,
usually the addresses of its pods. Without it every client looks like the proxy, so all callers share the failure and
sign-in limits and the audit log shows the address of the proxy. The chart refuses `ingress.enabled` and
`httpRoute.enabled` without it. Set it also when you publish the broker with an Ingress or route of your own.

```yaml
config:
  server:
    trustedProxies:
      - 198.51.100.0/24
```

The list should hold the proxies only: the broker believes the client address that these senders report. A range of
every address (`0.0.0.0/0`, `::/0`) is refused. If your proxy keeps the client address of the connection, leave the
list empty and set `security.requireTrustedProxies: false`.

With `service.type` `NodePort` or `LoadBalancer` the metrics port stays inside the cluster, on the Service
`<fullname>-metrics`. Kubernetes by default replaces the client address of such connections with the address of a node,
so clients share their limits. `service.externalTrafficPolicy: Local` keeps the address; a proxy in front that
`trustedProxies` names reports it. With `Local` only the nodes that run a broker replica answer. Look at the client
addresses in the audit log to check.

## Image digests

The published chart pins every image by digest in its default values: the broker (`image.digest`), the Playwright
server image of each configured version, the Playwright and CDP browser images and the pre-pull tool image.
`security.requireImageDigests: true` makes the chart refuse any image without an `@sha256:` suffix, so that an image
you override must be pinned too. The chart's `values-release.yaml` switches it on and nothing else.

The Playwright server images are tagged `<Playwright version>-<FastSteer version>`, for example
`docker.io/franshub/faststeer-playwright-server:1.65.1-0.1.2`. A release never overwrites the tags of an earlier
release. Each release publishes a server image for every Playwright version it supports (see the
[release notes](release-notes.md)); to add one of them to `config.playwright.versions`, take its digest from the
release notes, or verify the tag and read it, as [Upgrade](upgrade.md#add-or-retire-a-playwright-version) shows.

## Verify the installation

```sh
kubectl -n faststeer rollout status deploy/faststeer
kubectl -n faststeer port-forward svc/faststeer 8080:8080
curl -sS -H "Authorization: Bearer $FASTSTEER_TOKEN" https://faststeer.example.com/api/v1/info
```

`/api/v1/info` lists the supported Playwright versions and, for callers with `settings:read`, the egress status and the
pre-pull readiness of every image. Egress must read `enforced`. The broker also serves `/healthz` and `/readyz` on its
metrics port (9090).

## Next steps

- [Try it in kind](getting-started.md#try-it-in-kind)
- [Upgrade](upgrade.md)
- [Sizing](sizing.md)

## Uninstall

```sh
helm -n faststeer uninstall faststeer
```

Session pods are not part of the release. Uninstall the release when no sessions are running, or delete the sessions
namespace afterwards if you no longer need it. The seal Secret and the namespace the chart created for sessions
(`sessions.createNamespace`) follow the release's own rules: check what is left with `kubectl get all,secret -n`.

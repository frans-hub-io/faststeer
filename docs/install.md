# Install

## Requirements

- Kubernetes 1.33 or newer.
- A CNI that enforces NetworkPolicy.
- Helm 3.18 or newer.

## Install with Helm

The chart is published as an OCI artifact next to the images.

```sh
helm install faststeer oci://registry-1.docker.io/franshub/faststeer \
  --namespace faststeer --create-namespace \
  --values values.yaml
```

A minimal `values.yaml`:

```yaml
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

## Sessions namespace

Session pods run in the release namespace by default, so that `helm install` needs no extra rights. That layout is
for trials, because browser pods then share a namespace with the broker. Run production with a separate namespace: set `sessions.namespace`, and `sessions.createNamespace` to let the chart create
it with the Pod Security `restricted` labels (the installing user then needs the right to create namespaces), or create
and label it yourself. The chart's `ci/separate-namespace-values.yaml` shows the layout, and
`security.requireSeparateSessionsNamespace: true` refuses the default. See [Security model](security-model.md).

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

Set `config.server.trustedProxies` to the CIDRs of your ingress controller or gateway. Without it every client looks
like the proxy, so all callers share the failure and sign-in limits.

```yaml
config:
  server:
    trustedProxies:
      - 198.51.100.0/24
```

## Image digests

Set `image.digest` and give every Playwright `image`, `serverImage` and the CDP `image` an `@sha256:` suffix.
`security.requireImageDigests: true` makes the chart refuse any image without one. Release builds use
`values-release.yaml` from the chart, which switches that on.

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

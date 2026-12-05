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
for trials. A compromised broker could then reach every Secret and workload of the release namespace, so run
production with a separate namespace: set `sessions.namespace`, and `sessions.createNamespace` to let the chart create
it with the Pod Security `restricted` labels (the installing user then needs the right to create namespaces), or create
and label it yourself. The chart's `ci/separate-namespace-values.yaml` shows the layout, and
`security.requireSeparateSessionsNamespace: true` refuses the default. See [Security model](security-model.md).

The chart also renders a `ValidatingAdmissionPolicy` and binding, which are cluster-scoped. The installing user needs
the right to create them, or set `security.admissionPolicy.enabled: false` and accept that the broker's pod creation is
limited only by Pod Security.

## Image digests

Set `image.digest` and give every Playwright `image`, `serverImage` and the CDP `image` an `@sha256:` suffix.
`security.requireImageDigests: true` makes the chart refuse any image without one. Release builds use
`values-release.yaml` from the chart, which switches that on.

## Try it in kind

## Verify the installation

## Upgrade

## Uninstall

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

Session pods run in the release namespace by default. Set `sessions.namespace` to use a separate namespace, and
`sessions.createNamespace` to let the chart create it.

## Try it in kind

## Verify the installation

## Upgrade

## Uninstall

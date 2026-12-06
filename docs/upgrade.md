# Upgrade

## Before you start

- Read the release notes of the version you move to.
- Keep your `values.yaml` in version control and render the new chart with `helm template`, or compare it with the installed one.
- Check `kubectl -n faststeer get deploy faststeer` and `GET /api/v1/info`: the broker should be ready and egress
  `enforced`.
- Keep the session seal Secret (see [Install](install.md#session-seal-key)). If you render with `helm template` or a
  GitOps tool, make sure it uses `sessionSeal.existingSecret`, or each render would create a different key.

## Upgrade the broker

```sh
helm upgrade faststeer oci://registry-1.docker.io/franshub/faststeer \
  --namespace faststeer --version <new> --values values.yaml
```

The broker rolls out one replica at a time. A replica that is stopping goes through a drain:

1. `/readyz` fails, so it receives no new connections.
2. Open sessions get `config.server.shutdownGraceSeconds` (default 300) to finish.
3. What is still running at the end is closed, and the sessions end with the reason `shutdown`.

The pod's termination grace period is that value plus 30 seconds (`terminationGracePeriodSeconds` overrides it).
With more than one replica the chart adds a PodDisruptionBudget that keeps one available.

Session pods are separate from the broker. A Playwright session passes through a broker replica for its whole life,
so it ends when that replica's drain ends; an explicit CDP session lives on in its pod and its client reconnects to
another replica with the same token. Plan upgrades for quiet periods, or raise `shutdownGraceSeconds`.

Changing `config` or `teams` in the values changes the broker's ConfigMap, and the chart's checksum annotation rolls
the Deployment.

## Add or retire a Playwright version

To support a new minor version, add an entry to `config.playwright.versions` with its `image` and `serverImage` (both
by digest), and upgrade. The pre-pull DaemonSet pulls the images on every node first. Check
`faststeer_prepull_nodes_ready` before you announce the version. To retire a version, remove its entry once nobody
uses it: `faststeer_playwright_requests_total{version="1.64"}` shows who still connects.

Update the warm pool keys (`playwright-1.65`) when you change versions, because the pool is keyed by image.

## Session seal key

Changing the seal key ends the broker's recognition of running sessions: pods created under the old key are ignored
and run until their deadline. Rotate the key in a quiet period.

## Roll back

`helm rollback faststeer` returns to the previous release. Roll back the chart, not the seal Secret.

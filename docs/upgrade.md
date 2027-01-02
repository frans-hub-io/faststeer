# Upgrade

## Before you start

- Read the [release notes](release-notes.md) of the version you move to, and verify the release as
  [Releases and verification](releases.md) shows.
- Keep your `values.yaml` in version control and render the new chart with `helm template`, or compare it with the installed one.
- Check `kubectl -n faststeer get deploy faststeer` and `GET /api/v1/info`: the broker should be ready and egress
  `enforced`.
- Keep the session seal Secret (see [Install](install.md#session-seal-key)). If you render with `helm template` or a
  GitOps tool, make sure it uses `sessionSeal.existingSecret`, or each render would create a different key.

## Coming from 0.1.2 or earlier

Look at these points before you upgrade:

- **Do not use `--reuse-values`.** Helm then takes the defaults of the old chart and the new ones are missing. Pass
  your values file, or use `--reset-then-reuse-values` (Helm 3.14 or later). Where a value is missing anyway, the chart
  keeps the protection on: the policies are rendered, the default denied ranges hold and the checks below run. A switch
  that is neither `true` nor `false` stops the render.
- **`config.server.trustedProxies` must not hold every address.** `0.0.0.0/0` and `::/0` are refused, by the chart and
  by the broker. Name the ranges of your proxies.
- **Ingress and HTTPRoute need `config.server.trustedProxies`.** With `ingress.enabled` or `httpRoute.enabled` and an
  empty list the chart stops with a message. Set the CIDRs of your ingress or gateway, or accept the old behaviour with
  `security.requireTrustedProxies: false`; see [Install](install.md#behind-an-ingress).
- **`tokens.static` takes hashes only**, in the documented form `<name>:<role>:sha256:<hex digest>`. Replace a plain
  token in the values with its hash (`printf %s "$TOKEN" | sha256sum`); clients keep their token. A Secret of your own
  (`tokens.existingSecret`) is read as before.
- **The role `user` manages its own API tokens only.** The tokens of a team are for `lead` and `admin`. A role of your
  own with `tokens:*` keeps the whole team; one that lists `tokens:read` and `tokens:write` now covers own tokens, so
  add `tokens:manage` where it should cover the team. Callers see other tokens as not found. Tokens created before the
  upgrade belong to the person with the name of the creator. Those that a static token created, or a person with the
  name of a static token, can only be managed with `tokens:manage`; they keep working.
- **API tokens have caps**: 100 active tokens per creator and 5 000 in the installation, and a limit of creates.
  Existing tokens keep working. Raise `config.limits.tokensPerCreator` or `tokensTotal` if you need more; see
  [Limits](limits.md#api-tokens).
- **User names belong to one identity.** With OIDC the first sign-in after the upgrade records the identity of each
  user name. People keep their sign-ins and running sessions. Set `oidc.bindIdentity: false` before you upgrade if your
  provider has no stable `sub`, and `oidc.pairwiseSubjects: true` if it gives one person another `sub` for every client;
  see [User names](teams.md#user-names).
- **`service.type` `NodePort` or `LoadBalancer`** no longer publishes the metrics port. Scrape the Service
  `<fullname>-metrics`.

## Upgrade the broker

```sh
helm upgrade faststeer oci://ghcr.io/frans-hub-io/charts/faststeer \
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
the Deployment. Changing `tokens.static` does the same through a checksum of the Secret the chart renders. Secrets that you manage yourself are different: see [Rotate secrets](#rotate-secrets).

### From 0.1.2

These defaults are stricter. Check them before you upgrade:

- **Admission policies.** `security.admissionPolicy.enabled` is now `true`, so `helm template` renders the policies too.
  The identity that applies the chart needs the right to create `ValidatingAdmissionPolicy` objects and their bindings.
  With `auto` the render fails when Helm cannot see the API. Set `false` to go on without the policies.
- **Denied ranges.** `168.63.129.16/32`, `::/96`, `::ffff:0:0:0/96` and `fec0::/10` are new in the defaults, and
  the chart adds them to lists of your own too. To reach such an address, name it in an `allow` rule; the egress probe
  tries `168.63.129.16` and refuses the sessions of a team that can reach it.
- **IPv6.** `networkPolicy.sessions.ipv6: true` now needs an IPv6 range in `nodeCIDRs`.
- **Broker memory.** Large messages wait for room in `config.limits.messageMemoryBytes`, which follows the memory limit
  of the broker. The render fails when it does not fit that limit; see [Sizing](sizing.md#broker-memory).
- **`/json` answers** have only the fields Chrome documents for a tab, and always the content type and status of the
  broker.

Running sessions go on, and replicas of both versions accept each other's session pods while the update rolls out and
after a rollback.

## Rotate secrets

The broker reads its static tokens, the OIDC client secret, the PostgreSQL URL and the session seal key when it starts.

- **Static tokens in the values** (`tokens.static`): change the value and run `helm upgrade`. The Deployment rolls,
  and a token you removed stops working when the rollout has finished:

    ```sh
    kubectl -n faststeer rollout status deploy/faststeer --timeout=600s
    ```

- **Secrets you manage yourself** (`tokens.existingSecret`, `oidc.existingSecret`, `postgres.existingSecret`,
  `sessionSeal.existingSecret`) and an inline `postgres.url`: changing them does not roll the broker. Update the
  Secret or the value, then restart the broker and wait for the rollout:

    ```sh
    kubectl -n faststeer rollout restart deploy/faststeer
    kubectl -n faststeer rollout status deploy/faststeer --timeout=600s
    ```

    Until the last old replica has stopped, it still accepts a token you removed. When you revoke a token because it
    leaked, restart at once.

The FastProof token (`fastproof.existingSecret`) is the exception: the broker reads it on every push, so a rotated
Secret takes effect without a restart. A rollout drains sessions as described above, so restart in a quiet period
unless you are revoking a token. Rotating the seal key has its own effect on running sessions: see
[Session seal key](#session-seal-key).

## Add or retire a Playwright version

To support a new minor version, add an entry to `config.playwright.versions` with its `image` and `serverImage` (both
by digest), and upgrade. Every FastSteer release publishes a Playwright server image for each version in its
[release notes](release-notes.md), tagged `<Playwright version>-<FastSteer version>`. Verify the signature of the tag first, with `IDENTITY` and
`ISSUER` as [Releases and verification](releases.md#verify-the-signatures) sets them, then take the digests:

```sh
cosign verify --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" \
  docker.io/franshub/faststeer-playwright-server:1.64.1-0.1.2
docker buildx imagetools inspect docker.io/franshub/faststeer-playwright-server:1.64.1-0.1.2 \
  --format '{{json .Manifest}}' | jq -r .digest
docker buildx imagetools inspect mcr.microsoft.com/playwright:v1.64.1-noble --format '{{json .Manifest}}' | jq -r .digest
```

Helm replaces lists as a whole, so repeat the entries you keep. `helm show values
oci://ghcr.io/frans-hub-io/charts/faststeer --version 0.1.2` prints the default entry with its digests.

```yaml
config:
  playwright:
    versions:
      - minor: "1.65"
        image: mcr.microsoft.com/playwright:v1.65.1-noble@sha256:<digest>
        serverImage: docker.io/franshub/faststeer-playwright-server:1.65.1-0.1.2@sha256:<digest>
        browsers: [chromium, firefox, webkit]
        channels: [chromium, chromium-headless-shell]
        runAsUser: 1001
      - minor: "1.64"
        image: mcr.microsoft.com/playwright:v1.64.1-noble@sha256:<digest>
        serverImage: docker.io/franshub/faststeer-playwright-server:1.64.1-0.1.2@sha256:<digest>
        browsers: [chromium, firefox, webkit]
        channels: [chromium, chromium-headless-shell]
        runAsUser: 1001
```

When you upgrade FastSteer, move the server images of the extra versions to the tags of the new release as well. The
pre-pull DaemonSet pulls the images on every node first. Check
`faststeer_prepull_nodes_ready` before you announce the version. To retire a version, remove its entry once nobody
uses it: `faststeer_playwright_requests_total{version="1.64"}` shows who still connects.

Update the warm pool keys (`playwright-1.65`) when you change versions, because the pool is keyed by image.

## Session seal key

Changing the seal key ends the broker's recognition of running sessions: pods created under the old key are ignored
and run until their deadline. Rotate the key in a quiet period.

## Roll back

`helm rollback faststeer` returns to the previous release. Roll back the chart, not the seal Secret.

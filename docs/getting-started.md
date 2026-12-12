# Getting started

This page installs FastSteer twice: in a throwaway kind cluster to see it work, and in a real cluster with the
settings you need to keep it. Both use the Helm chart; [Install](install.md) explains every option.

## What you need

- Kubernetes 1.33 or newer, and a CNI that enforces NetworkPolicy. kind's default CNI does not, so a kind trial needs
  Calico or Cilium.
- Helm 3.18 or newer, `kubectl`, and Node.js 20 or newer for the client examples.

## Try it in kind

Create a cluster without the default CNI and install a CNI that enforces NetworkPolicy (Calico or Cilium). The
repository's `tests/kind/` directory has working cluster configurations (`kind-calico.yaml`, `kind-cilium.yaml`) and
the values that CI installs the CNIs with. Wait until the nodes are `Ready` before you continue.

Create a token. The broker stores only its SHA-256 hash.

```sh
TOKEN=$(head -c 24 /dev/urandom | base64 | tr -d '=+/')
HASH=$(printf %s "$TOKEN" | sha256sum | cut -d' ' -f1)
echo "$TOKEN" > faststeer.token
```

Install with a `values.yaml` like this one. Put the pod, service and node ranges of your kind cluster in the three
`CIDRs` lists (the pod range is the `podSubnet` of the kind configuration; the documentation ranges below are
placeholders). The broker refuses sessions until it has proved that a session pod cannot reach the cluster.

```yaml
sessions:
  namespace: faststeer-sessions
  createNamespace: true
networkPolicy:
  sessions:
    clusterCIDRs: [198.51.100.0/24]
    serviceCIDRs: [203.0.113.0/24]
    nodeCIDRs: [192.0.2.0/24]
config:
  server:
    publicUrl: http://127.0.0.1:8080
    allowedHosts: [127.0.0.1:8080]
  platform:
    store: memory
teams:
  - name: web
    maxSessions: 5
tokens:
  static:
    - "me:admin:sha256:<HASH>"
```

```sh
helm install faststeer oci://registry-1.docker.io/franshub/faststeer \
  --namespace faststeer --create-namespace --values values.yaml
kubectl -n faststeer port-forward svc/faststeer 8080:8080
```

Replace `<HASH>` with the value of `$HASH`, and the three CIDRs with the real ranges of your cluster. The `memory` store
keeps tokens only in the broker's memory, which is right for a trial and wrong for anything else.

Check that the broker is ready and has verified egress:

```sh
curl -sS -H "Authorization: Bearer $(cat faststeer.token)" http://127.0.0.1:8080/api/v1/info
```

Then run a first Playwright script (see [Playwright](playwright.md) for the details):

```js
import { chromium } from 'playwright-core';

const browser = await chromium.connect('ws://127.0.0.1:8080/playwright', {
  headers: { Authorization: `Bearer ${process.env.FASTSTEER_TOKEN}` },
});
const page = await browser.newPage();
await page.goto('https://example.com');
console.log(await page.title());
await browser.close();
```

Open `http://127.0.0.1:8080/sessions` while it runs to see the session and its [live view](live-view.md).

## A real cluster

A production install differs from the trial in six places.

1. **Sessions namespace.** Run browser pods in a namespace of their own with Pod Security `restricted`:
   `sessions.namespace` and `sessions.createNamespace: true`. The chart refuses the shared layout unless you set
   `security.requireSeparateSessionsNamespace: false`.
   Install the broker in a namespace where only the people and pipelines that deploy FastSteer may create
   workloads, and list them in `security.admissionPolicy.lookalikePods.brokerDeployers`.
2. **Sign-in.** Use OIDC for people (`oidc.*`) and team scopes in `access.bindings`; keep `tokens.static` for CI.
   See [Teams and quotas](teams.md).
3. **Store.** Keep `config.platform.store: kube` (the default), or use PostgreSQL, so that tokens survive restarts and
   all replicas agree.
4. **Network.** Set `networkPolicy.sessions.clusterCIDRs`, `serviceCIDRs` and `nodeCIDRs`, name your ingress
   namespaces in `networkPolicy.broker.ingressFrom`, and set `config.server.trustedProxies`. See
   [Egress and CNIs](egress.md).
5. **Images.** Pin every image by digest and set `security.requireImageDigests: true`.
6. **Capacity.** Pick `maxSessions` per team, a warm pool and `replicaCount` with [Sizing](sizing.md).

Publish the broker through an Ingress or an HTTPRoute (`ingress.*`, `httpRoute.*`), set `config.server.publicUrl` to
the public address, and list its host in `config.server.allowedHosts`. WebSocket connections must pass through
unchanged, and your proxy's idle timeout must be longer than your longest quiet period in a test.

Then follow [Install](install.md) for the seal key and the checks, and hand your users the URL and a token.

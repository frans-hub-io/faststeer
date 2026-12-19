# Getting started

This page installs FastSteer twice: in a throwaway kind cluster to see it work, and in a real cluster with the
settings you need to keep it. Both use the published Helm chart, `oci://ghcr.io/frans-hub-io/charts/faststeer`;
[Install](install.md) explains every option.

## What you need

- Kubernetes 1.33 or newer, and a CNI that enforces NetworkPolicy. kind's default CNI does not, so the trial below
  installs Cilium.
- Helm 3.18 or newer and `kubectl`.
- For the trial: Docker, [kind](https://kind.sigs.k8s.io/) 0.29 or newer (its default node image is Kubernetes 1.33 or
  newer), `curl`, `jq`, and Node.js 20 or newer for the client example.

## Try it in kind

Every command below runs in one shell, in an empty directory. CI runs this section as written against every release
candidate.

```sh
mkdir faststeer-trial && cd faststeer-trial
```

Create a cluster without kind's default CNI. The pod and service ranges are kind's defaults, written out because the
chart needs them.

```yaml title="kind.yaml"
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  podSubnet: 10.244.0.0/16
  serviceSubnet: 10.96.0.0/16
```

```sh
kind create cluster --name faststeer --config kind.yaml
helm install cilium cilium --repo https://helm.cilium.io --version 1.20.5 \
  --namespace kube-system --set ipam.mode=kubernetes --set operator.replicas=1 --wait --timeout 10m
kubectl wait --for=condition=Ready node --all --timeout=300s
```

Create a token for yourself. The broker stores only its SHA-256 hash; keep `faststeer.token` to sign in later. On
macOS without GNU coreutils, use `shasum -a 256` instead of `sha256sum`.

```sh
head -c 24 /dev/urandom | base64 | tr -d '=+/\n' > faststeer.token
FASTSTEER_TOKEN=$(cat faststeer.token)
export FASTSTEER_TOKEN
HASH=$(printf %s "$FASTSTEER_TOKEN" | sha256sum | cut -d' ' -f1)
```

The broker refuses sessions until it has proved that a session pod cannot reach the cluster, so it needs the pod,
service and node ranges. The node range is the subnet of kind's Docker network:

```sh
NODE_CIDR=$(docker network inspect kind --format '{{range .IPAM.Config}}{{println .Subnet}}{{end}}' | grep -v : | head -n 1)
echo "$NODE_CIDR"
```

Write the values for the trial:

```yaml title="values.yaml"
sessions:
  namespace: faststeer-sessions
  createNamespace: true
networkPolicy:
  sessions:
    clusterCIDRs: [10.244.0.0/16]
    serviceCIDRs: [10.96.0.0/16]
config:
  server:
    publicUrl: http://127.0.0.1:8080
    allowedHosts: [127.0.0.1:8080]
  platform:
    store: memory
teams:
  - name: web
    maxSessions: 5
```

Install the chart with the node range and your token's hash, and reach the broker through a port-forward that keeps
running in the background:

```sh
helm install faststeer oci://ghcr.io/frans-hub-io/charts/faststeer --version 0.1.1 \
  --namespace faststeer --create-namespace --values values.yaml \
  --set-string "networkPolicy.sessions.nodeCIDRs[0]=$NODE_CIDR" \
  --set-string "tokens.static[0]=me:admin:sha256:$HASH"
kubectl -n faststeer rollout status deploy/faststeer --timeout=300s
kubectl -n faststeer port-forward svc/faststeer 8080:8080 > /dev/null 2>&1 &
sleep 3
```

The `memory` store keeps tokens only in the broker's memory, which is right for a trial and wrong for anything else.
The chart prints notes after the install; on kind you can ignore the warning about `brokerDeployers`.

Wait until the broker has verified egress and every node has pulled the browser images (the Playwright image is
large, so the first pull takes a few minutes):

```sh
for _ in $(seq 90); do
  curl -fsS -H "Authorization: Bearer $FASTSTEER_TOKEN" http://127.0.0.1:8080/api/v1/info \
    | jq -e '.egress.status == "enforced" and all((.prepull // [])[]; .ready)' > /dev/null && break
  sleep 10
done
curl -fsS -H "Authorization: Bearer $FASTSTEER_TOKEN" http://127.0.0.1:8080/api/v1/info \
  | jq '{version, egress: .egress.status, prepull: [(.prepull // [])[] | {key, ready}]}'
```

Install the Playwright client. Its minor version must be one the broker serves: the chart configures 1.65, and a
client of another minor version gets `428 Precondition Required` with the list of supported versions (see
[Versions and the 428 rule](playwright.md#versions-and-the-428-rule)).

```sh
npm init -y > /dev/null
npm i playwright-core@1.65
```

Save a first script:

```js title="first.mjs"
import { chromium } from 'playwright-core';

const browser = await chromium.connect('ws://127.0.0.1:8080/playwright', {
  headers: { Authorization: `Bearer ${process.env.FASTSTEER_TOKEN}` },
});
const page = await browser.newPage();
await page.goto('https://example.com');
console.log(await page.title());
await browser.close();
```

Run it. It prints `Example Domain`:

```sh
node first.mjs
```

When the script closes the browser, the broker ends the session and removes its pod. That takes a few seconds; until
the pod is gone the session is `ending`, and then `GET /api/v1/sessions?ended=true` lists it among the sessions that
ended recently. Wait for it and print it:

```sh
for _ in $(seq 30); do
  curl -fsS -H "Authorization: Bearer $FASTSTEER_TOKEN" "http://127.0.0.1:8080/api/v1/sessions?ended=true" \
    | jq -e '.items[0] // empty' && break
  sleep 2
done
```

It prints the session with `"state": "ended"` and `"endReason": "client_closed"`.

The web interface and its [live view](live-view.md) need people to sign in with OIDC, which this token-only trial does
not configure: opening `http://127.0.0.1:8080/` shows a page that says so and how to turn it on (see
[Teams and quotas](teams.md#sign-in-and-tokens)). [Playwright](playwright.md) covers test runners
and options, [CDP and agents](clients.md) covers Puppeteer and browser agents, and [MCP server](mcp.md) lets an agent
create sessions itself.

When you are done, delete the cluster with `kind delete cluster --name faststeer`.

## A real cluster

A production install differs from the trial in six places.

1. **Sessions namespace.** Run browser pods in a namespace of their own with Pod Security `restricted`:
   `sessions.namespace` and `sessions.createNamespace: true`. The chart refuses the shared layout unless you set
   `security.requireSeparateSessionsNamespace: false`.
   Install the broker in a namespace where only the people and pipelines that deploy FastSteer may create
   workloads, and list them in `security.admissionPolicy.lookalikePods.brokerDeployers`.
2. **Sign-in.** Use OIDC for people (`oidc.*`) and team scopes in `access.bindings`; keep `tokens.static` or
   `tokens.existingSecret` for CI. See [Teams and quotas](teams.md).
3. **Store.** Keep `config.platform.store: kube` (the default), or use PostgreSQL, so that tokens survive restarts and
   all replicas agree.
4. **Network.** Set `networkPolicy.sessions.clusterCIDRs`, `serviceCIDRs` and `nodeCIDRs`, name your ingress
   namespaces in `networkPolicy.broker.ingressFrom`, and set `config.server.trustedProxies`. See
   [Egress and CNIs](egress.md).
5. **Images.** The published chart pins every image by digest. Keep that, and set
   `security.requireImageDigests: true` (the chart's `values-release.yaml` does only that) so that every image you
   override must be pinned too. See [Image digests](install.md#image-digests).
6. **Capacity.** Pick `maxSessions` per team, a warm pool and `replicaCount` with [Sizing](sizing.md).

Publish the broker through an Ingress or an HTTPRoute (`ingress.*`, `httpRoute.*`), set `config.server.publicUrl` to
the public address, and list its host in `config.server.allowedHosts`. WebSocket connections must pass through
unchanged, and your proxy's idle timeout must be longer than your longest quiet period in a test.

Then follow [Install](install.md) for the seal key and the checks, and hand your users the URL and a token.

import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import http from 'node:http';
import { basename } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

export { sleep };

export const env = {
  url: new URL(process.env.FASTSTEER_URL ?? 'http://127.0.0.1:18080'),
  replicaUrls: (process.env.FASTSTEER_REPLICA_URLS ?? '').split(',').filter(Boolean),
  metricsUrl: process.env.FASTSTEER_METRICS_URL ?? '',
  token: process.env.FASTSTEER_TOKEN ?? '',
  team: process.env.FASTSTEER_TEAM ?? 'web',
  wideTeam: process.env.FASTSTEER_WIDE_TEAM ?? 'wide',
  lockedTeam: process.env.FASTSTEER_LOCKED_TEAM ?? 'locked',
  namespace: process.env.FASTSTEER_NAMESPACE ?? 'faststeer',
  sessionsNamespace: process.env.FASTSTEER_SESSIONS_NAMESPACE ?? 'faststeer-sessions',
  release: process.env.FASTSTEER_RELEASE ?? 'faststeer',
  kubectl: process.env.KUBECTL ?? 'kubectl',
  egressEnforced: (process.env.FASTSTEER_EGRESS_ENFORCED ?? '1') === '1',
  liveView: (process.env.FASTSTEER_LIVE_VIEW ?? '1') === '1',
  publicUrl: process.env.FASTSTEER_PUBLIC_URL ?? 'https://example.com',
  busybox: process.env.FASTSTEER_BUSYBOX_IMAGE ?? 'docker.io/library/busybox:1.38.0-musl@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6',
  outDir: process.env.FASTSTEER_OUT_DIR ?? '',
};

export const baseUrl = env.url.origin;
export const wsBase = baseUrl.replace(/^http/, 'ws');

let failures = 0;

export function report(ok, name, detail) {
  if (!ok) failures += 1;
  const suffix = detail ? `: ${detail}` : '';
  console.log(`${ok ? 'ok' : 'not ok'} - ${name}${suffix}`);
}

export function skip(name, why) {
  console.log(`ok - ${name} # SKIP ${why}`);
}

export function firstLine(err) {
  return err instanceof Error ? err.message.split('\n')[0] : String(err);
}

export async function step(name, fn) {
  try {
    await fn();
    report(true, name);
    return true;
  } catch (err) {
    report(false, name, firstLine(err));
    return false;
  }
}

export function assert(cond, message) {
  if (!cond) throw new Error(message);
}

let finished = false;

process.on('exit', (code) => {
  if (finished) return;
  console.log(`not ok - ${basename(process.argv[1] ?? 'suite')} stopped before finishing (exit status ${code})`);
  process.exitCode = 1;
});

export function finish() {
  finished = true;
  if (failures > 0) {
    console.log(`# ${failures} check(s) failed`);
    process.exitCode = 1;
  }
}

export function random(bytes = 16) {
  return randomBytes(bytes).toString('hex');
}

export function randomId() {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567';
  const raw = randomBytes(26);
  let out = '';
  for (const byte of raw) out += alphabet[byte % 32];
  return out;
}

export function kube(args, options = {}) {
  return execFileSync(env.kubectl, args, { encoding: 'utf8', timeout: 60000, ...options });
}

export function kubeTry(args, options = {}) {
  try {
    return { ok: true, out: kube(args, options) };
  } catch (err) {
    return { ok: false, out: `${err.stdout ?? ''}${err.stderr ?? ''}`, status: err.status };
  }
}

export function kubeJson(args) {
  return JSON.parse(kube([...args, '-o', 'json']));
}

export function applyYaml(text) {
  return kube(['apply', '-f', '-'], { input: text });
}

export function sessionPods(extraSelector = '') {
  const selector = ['faststeer.franshub.io/session=true', 'faststeer.franshub.io/session-id', extraSelector]
    .filter(Boolean)
    .join(',');
  return kubeJson(['get', 'pods', '-n', env.sessionsNamespace, '-l', selector]).items;
}

export function sessionPod(id) {
  const items = kubeJson(['get', 'pods', '-n', env.sessionsNamespace, '-l', `faststeer.franshub.io/session-id=${id}`]).items;
  return items[0];
}

export function brokerLogs(since = '10m') {
  return kube(
    ['logs', '-n', env.namespace, '-l', 'app.kubernetes.io/component=broker', '--tail=-1', `--since=${since}`, '--prefix'],
    { maxBuffer: 512 * 1024 * 1024 },
  );
}

export async function api(method, path, { base = baseUrl, token = env.token, headers = {}, body, timeout = 30000 } = {}) {
  const init = {
    method,
    headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...headers },
    signal: AbortSignal.timeout(timeout),
    redirect: 'manual',
  };
  if (body !== undefined) {
    init.body = typeof body === 'string' ? body : JSON.stringify(body);
    init.headers['Content-Type'] ??= 'application/json';
  }
  const res = await fetch(`${base}${path}`, init);
  const text = await res.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    json = undefined;
  }
  return { status: res.status, headers: res.headers, text, json };
}

export async function createCdpSession({ team = env.team, ttl = { idleSeconds: 300, maxSeconds: 900 }, ref = 'e2e' } = {}) {
  const res = await api('POST', '/api/v1/sessions', {
    body: { kind: 'cdp', team, browser: 'chromium', ttl, ref, wait: true, waitSeconds: 90 },
    timeout: 120000,
  });
  assert(res.status === 201, `create session answered ${res.status}: ${res.text.slice(0, 200)}`);
  return { id: res.json.session.id, token: res.json.token, urls: res.json.urls, body: res.json };
}

export async function endSession(id) {
  const res = await api('DELETE', `/api/v1/sessions/${id}`);
  return res.status;
}

export async function waitPodGone(id, seconds = 30) {
  const until = Date.now() + seconds * 1000;
  while (Date.now() < until) {
    if (sessionPods(`faststeer.franshub.io/session-id=${id}`).length === 0) return true;
    await sleep(500);
  }
  return false;
}

export function upgrade(base, path, headers = {}) {
  const url = new URL(path, base);
  return new Promise((resolve, reject) => {
    const req = http.request({
      hostname: url.hostname,
      port: url.port,
      path: `${url.pathname}${url.search}`,
      method: 'GET',
      headers: {
        Connection: 'Upgrade',
        Upgrade: 'websocket',
        'Sec-WebSocket-Version': '13',
        'Sec-WebSocket-Key': randomBytes(16).toString('base64'),
        ...headers,
      },
      timeout: 20000,
    });
    req.on('upgrade', (res, socket) => {
      socket.destroy();
      resolve({ status: res.statusCode, upgraded: true, body: '' });
    });
    req.on('response', (res) => {
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => resolve({ status: res.statusCode, upgraded: false, body: Buffer.concat(chunks).toString('utf8'), headers: res.headers }));
    });
    req.on('timeout', () => req.destroy(new Error('upgrade timed out')));
    req.on('error', reject);
    req.end();
  });
}

export function rawRequest(base, method, path, headers = {}, body) {
  const url = new URL(path, base);
  return new Promise((resolve, reject) => {
    const req = http.request(
      { hostname: url.hostname, port: url.port, path: `${url.pathname}${url.search}`, method, headers, timeout: 30000 },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString('utf8') }));
      },
    );
    req.on('timeout', () => req.destroy(new Error('request timed out')));
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

export function victimManifest(name) {
  const securityContext = '{allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}';
  const podSecurity = '{runAsNonRoot: true, runAsUser: 65534, runAsGroup: 65534, seccompProfile: {type: RuntimeDefault}}';
  return `apiVersion: v1
kind: Pod
metadata:
  name: ${name}
  namespace: ${env.sessionsNamespace}
  labels: {app: ${name}, faststeer.franshub.io/e2e: "true"}
spec:
  automountServiceAccountToken: false
  enableServiceLinks: false
  terminationGracePeriodSeconds: 0
  securityContext: ${podSecurity}
  containers:
    - name: c
      image: ${env.busybox}
      command: ["/bin/busybox", "httpd", "-f", "-vv", "-p", "8080", "-h", "/tmp"]
      securityContext: ${securityContext}
---
apiVersion: v1
kind: Service
metadata:
  name: ${name}
  namespace: ${env.sessionsNamespace}
  labels: {faststeer.franshub.io/e2e: "true"}
spec:
  selector: {app: ${name}}
  ports:
    - port: 8080
      targetPort: 8080
`;
}

export function controlManifest(name) {
  return `apiVersion: v1
kind: Pod
metadata:
  name: ${name}
  namespace: ${env.sessionsNamespace}
  labels: {faststeer.franshub.io/e2e: "true"}
spec:
  automountServiceAccountToken: false
  enableServiceLinks: false
  terminationGracePeriodSeconds: 0
  securityContext: {runAsNonRoot: true, runAsUser: 65534, runAsGroup: 65534, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: c
      image: ${env.busybox}
      command: ["/bin/busybox", "sleep", "3600"]
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
`;
}

export function brokerPositionManifest(name) {
  return `apiVersion: v1
kind: Pod
metadata:
  name: ${name}
  namespace: ${env.namespace}
  labels:
    app.kubernetes.io/name: faststeer
    app.kubernetes.io/instance: ${env.release}
    app.kubernetes.io/component: broker
    faststeer.franshub.io/e2e: "true"
spec:
  automountServiceAccountToken: false
  enableServiceLinks: false
  terminationGracePeriodSeconds: 0
  securityContext: {runAsNonRoot: true, runAsUser: 65534, runAsGroup: 65534, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: c
      image: ${env.busybox}
      command: ["/bin/busybox", "sleep", "3600"]
      readinessProbe:
        exec:
          command: ["/bin/busybox", "false"]
        periodSeconds: 60
      resources: {requests: {cpu: 10m, memory: 16Mi}, limits: {cpu: 100m, memory: 32Mi}}
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
`;
}

export function cleanupFixtures() {
  kubeTry(['delete', 'pods,services', '-n', env.sessionsNamespace, '-l', 'faststeer.franshub.io/e2e=true', '--wait=false']);
  kubeTry(['delete', 'pods', '-n', env.namespace, '-l', 'faststeer.franshub.io/e2e=true', '--wait=false']);
}

export function waitReady(selector, seconds = 120) {
  kube(['wait', '--for=condition=Ready', 'pod', '-n', env.sessionsNamespace, '-l', selector, `--timeout=${seconds}s`]);
}

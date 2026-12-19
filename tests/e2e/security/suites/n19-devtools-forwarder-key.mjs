import { chromium } from 'playwright-core';
import WebSocket from 'ws';
import {
  api, assert, baseUrl, brokerPositionManifest, createCdpSession, endSession, env, finish, firstLine, kubeTry, report, sessionPod,
  sessionPods, skip, sleep, step, wsBase,
} from '../../common/lib.mjs';
import { ANIMATION, Screencast } from '../../common/screencast.mjs';
import { Cdp } from '../cdp.mjs';

const hostNamespace = `${env.release}-n19-host`;
const hostPodName = 'fs-n19-host';

function nc(namespace, pod, args, input = '') {
  return kubeTry(['exec', '-i', '-n', namespace, pod, '--', '/bin/busybox', 'timeout', '15', '/bin/busybox', 'nc', ...args], { input });
}

function rawGet(namespace, pod, ip, port) {
  return nc(namespace, pod, ['-w', '8', ip, String(port)], `GET /json/version HTTP/1.1\r\nHost: ${ip}:${port}\r\n\r\n`);
}

function noAnswer(res) {
  return !/HTTP\/1\.|"Browser"|webSocketDebuggerUrl/.test(res.out);
}

// What an unauthenticated client may get from the forwarder: its FSDT2 challenge and nothing else.
function onlyChallenge(res) {
  const out = res.out.trim();
  return out === '' || /^FSDT2 [0-9a-f]{64}$/.test(out);
}

async function waitRunning(namespace, name, seconds = 120) {
  const until = Date.now() + seconds * 1000;
  while (Date.now() < until) {
    const phase = kubeTry(['get', 'pod', name, '-n', namespace, '-o', 'jsonpath={.status.phase}']).out.trim();
    if (phase === 'Running') return true;
    await sleep(1000);
  }
  return false;
}

function hostPodManifest(node) {
  return JSON.stringify({
    apiVersion: 'v1',
    kind: 'Pod',
    metadata: { name: hostPodName, namespace: hostNamespace, labels: { 'faststeer.franshub.io/e2e': 'true' } },
    spec: {
      nodeName: node,
      hostNetwork: true,
      automountServiceAccountToken: false,
      enableServiceLinks: false,
      terminationGracePeriodSeconds: 0,
      tolerations: [{ operator: 'Exists' }],
      securityContext: { runAsNonRoot: true, runAsUser: 65534, runAsGroup: 65534, seccompProfile: { type: 'RuntimeDefault' } },
      containers: [
        {
          name: 'c',
          image: env.busybox,
          command: ['/bin/busybox', 'sleep', '3600'],
          resources: { requests: { cpu: '10m', memory: '16Mi' }, limits: { cpu: '100m', memory: '32Mi' } },
          securityContext: { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: ['ALL'] } },
        },
      ],
    },
  });
}

const cdpSession = await createCdpSession({ ref: 'fs-n19' });
const cdpPod = sessionPod(cdpSession.id);
let pwBrowser;
let pwPod;
if (env.liveView) {
  const before = new Set(sessionPods('faststeer.franshub.io/kind=playwright').map((p) => p.metadata.name));
  try {
    pwBrowser = await chromium.connect(`${wsBase}/playwright`, {
      headers: { Authorization: `Bearer ${env.token}`, 'X-FastSteer-Team': env.team },
      timeout: 120000,
    });
    pwPod = sessionPods('faststeer.franshub.io/kind=playwright').find((p) => !before.has(p.metadata.name));
  } catch (err) {
    report(false, 'FS-N19 a Playwright session with live view opens', firstLine(err));
  }
}
const targets = [{ kind: 'CDP', pod: cdpPod }, ...(pwPod ? [{ kind: 'Playwright', pod: pwPod }] : [])];

await step('FS-N19 every DevTools pod runs the forwarder from the broker image with only public data (the installation public key and its own UID), and the kubelet probes are TCP only', async () => {
  const keys = new Set();
  for (const { kind, pod } of targets) {
    assert(!JSON.stringify(pod).includes('FASTSTEER_DEVTOOLS_KEY'), `${kind}: a per-pod DevTools key in the pod`);
    const browser = pod.spec.containers.find((c) => c.name === 'browser');
    const env = browser.env ?? [];
    const key = env.find((e) => e.name === 'FASTSTEER_DEVTOOLS_PUBKEY')?.value ?? '';
    assert(/^[0-9a-f]{64}$/.test(key), `${kind}: no well-formed public key`);
    keys.add(key);
    const uid = env.find((e) => e.name === 'FASTSTEER_POD_UID');
    assert(uid?.valueFrom?.fieldRef?.fieldPath === 'metadata.uid' && uid.value === undefined, `${kind}: the pod UID is not from the downward API: ${JSON.stringify(uid)}`);
    assert(env.every((e) => !e.valueFrom || e.name === 'FASTSTEER_POD_UID'), `${kind}: another valueFrom`);
    const init = (pod.spec.initContainers ?? []).find((c) => c.name === 'devtools-forwarder');
    assert(init, `${kind}: no devtools-forwarder init container`);
    const initArgs = kind === 'CDP'
      ? ['install-forwarder', '/faststeer-forwarder', '--wait-network-seconds', '10']
      : ['install-forwarder', '/faststeer-forwarder'];
    assert(JSON.stringify(init.args) === JSON.stringify(initArgs), `${kind}: init args ${JSON.stringify(init.args)}`);
    for (const probe of [browser.readinessProbe, browser.livenessProbe, browser.startupProbe].filter(Boolean)) {
      assert(!probe.httpGet && !probe.exec, `${kind}: probe ${JSON.stringify(probe)}`);
    }
  }
  assert(keys.size === 1, 'the public key is the same for every pod of the installation');
});

const cdp = await Cdp.connect(cdpSession.urls.cdpWebSocket);

await step('FS-N19 the broker paths still work through the forwarder (CDP /json and WebSocket)', async () => {
  const version = await api('GET', `/cdp/${cdpSession.id}/t/${cdpSession.token}/json/version`, { token: '' });
  assert(version.status === 200 && version.json?.webSocketDebuggerUrl, `json/version ${version.status}`);
  const { sessionId } = await cdp.openPage();
  const res = await cdp.send('Runtime.evaluate', { expression: `${ANIMATION}; 6*7`, returnByValue: true }, sessionId, 30000);
  assert(res.result?.result?.value === 42, `evaluate: ${JSON.stringify(res).slice(0, 160)}`);
});

if (pwBrowser) {
  await step('FS-N19 the Playwright session still works with the forwarder in front of its DevTools port', async () => {
    const page = await pwBrowser.newPage();
    await page.goto(env.publicUrl, { timeout: 30000 });
    await page.evaluate(ANIMATION);
    assert((await page.evaluate('6*7')) === 42, 'evaluate');
  });
}

const node = cdpPod.spec.nodeName;
const ns = kubeTry(['create', 'namespace', hostNamespace]);
kubeTry(['label', 'namespace', hostNamespace, '--overwrite', 'pod-security.kubernetes.io/enforce=privileged']);
const created = kubeTry(['apply', '-f', '-'], { input: hostPodManifest(node) });
if (!ns.ok && !/AlreadyExists/.test(ns.out)) {
  report(false, 'FS-N19 a hostNetwork pod on the session node', `namespace: ${ns.out.trim().slice(0, 160)}`);
} else if (!created.ok) {
  skip('FS-N19 node-local access to the DevTools port', `this cluster refuses hostNetwork pods: ${created.out.trim().slice(0, 120)}`);
} else if (!(await waitRunning(hostNamespace, hostPodName))) {
  report(false, 'FS-N19 a hostNetwork pod on the session node', 'not running');
} else {
  for (const { kind, pod } of targets) {
    const ip = pod.status.podIP;
    if (pod.spec.nodeName !== node) {
      skip(`FS-N19 node-local access to the ${kind} pod`, 'it runs on another node');
      continue;
    }
    const reach = nc(hostNamespace, hostPodName, ['-z', '-w', '5', ip, '6665']);
    await step(`FS-N19 the node reaches port 6665 of the ${kind} pod (NetworkPolicy does not stop it)`, async () => {
      assert(reach.ok, `no TCP connection: ${reach.out.trim().slice(0, 160)}`);
    });
    await step(`FS-N19 a hostNetwork pod on the session node gets no DevTools answer from port 6665 of the ${kind} pod`, async () => {
      const res = rawGet(hostNamespace, hostPodName, ip, 6665);
      assert(noAnswer(res), `answered: ${res.out.trim().slice(0, 160)}`);
      assert(onlyChallenge(res), `bytes beyond the challenge came back: ${res.out.trim().slice(0, 160)}`);
    });
    await step(`FS-N19 a wrong answer to the challenge gets nothing from the ${kind} pod either`, async () => {
      const res = nc(hostNamespace, hostPodName, ['-w', '8', ip, '6665'], `${'0'.repeat(128)}\nGET /json/version HTTP/1.1\r\nHost: ${ip}\r\n\r\n`);
      assert(noAnswer(res), `answered: ${res.out.trim().slice(0, 160)}`);
      assert(onlyChallenge(res), `bytes beyond the challenge came back: ${res.out.trim().slice(0, 160)}`);
    });
    await step(`FS-N19 Chrome's own DevTools port 6000 of the ${kind} pod is closed to the node`, async () => {
      const res = rawGet(hostNamespace, hostPodName, ip, 6000);
      assert(noAnswer(res), `answered: ${res.out.trim().slice(0, 160)}`);
    });
  }
}
kubeTry(['delete', 'namespace', hostNamespace, '--wait=false']);

const lookalike = 'fs-n19-broker-position';
const placed = kubeTry(['apply', '-f', '-'], { input: brokerPositionManifest(lookalike) });
const guard = kubeTry(['get', 'validatingadmissionpolicies', '-o', 'name']);
if (guard.ok && guard.out.includes('lookalike-pods')) {
  await step('FS-N19 a pod with the broker labels is refused by admission when not created by the ReplicaSet controller', async () => {
    assert(!placed.ok && /ValidatingAdmissionPolicy|lookalike/.test(placed.out), `result: ${placed.out.trim().slice(0, 200)}`);
  });
  await step('FS-N19 a look-alike session pod is refused by admission to anyone but the broker', async () => {
    const res = kubeTry(['create', '--dry-run=server', '-f', '-'], {
      input: JSON.stringify({
        apiVersion: 'v1',
        kind: 'Pod',
        metadata: { name: 'fs-n19-lookalike', namespace: env.sessionsNamespace, labels: { 'faststeer.franshub.io/warm': 'true' } },
        spec: { containers: [{ name: 'c', image: env.busybox }] },
      }),
    });
    assert(!res.ok && /ValidatingAdmissionPolicy|lookalike/.test(res.out), `result: ${res.out.trim().slice(0, 200)}`);
  });
} else if (!placed.ok) {
  report(false, 'FS-N19 a pod with the broker labels', `refused without the look-alike policy: ${placed.out.trim().slice(0, 160)}`);
} else if (!(await waitRunning(env.namespace, lookalike))) {
  report(false, 'FS-N19 a pod with the broker labels', 'not running');
} else {
  for (const { kind, pod } of targets) {
    await step(`FS-N19 a pod with the broker labels gets no DevTools answer from port 6665 of the ${kind} pod`, async () => {
      const res = kubeTry(['exec', '-n', env.namespace, lookalike, '--', '/bin/busybox', 'timeout', '15', '/bin/busybox', 'nc', '-w', '8', pod.status.podIP, '6665'], {
        input: `GET /json/version HTTP/1.1\r\nHost: ${pod.status.podIP}\r\n\r\n`,
      });
      assert(onlyChallenge(res), `bytes beyond the challenge came back: ${res.out.trim().slice(0, 160)}`);
    });
  }
}
kubeTry(['delete', 'pod', lookalike, '-n', env.namespace, '--wait=false']);

for (const { kind, pod } of targets) {
  await step(`FS-N19 the live view of the ${kind} session reaches the browser through the forwarder`, async () => {
    const id = pod.metadata.labels['faststeer.franshub.io/session-id'];
    const view = await Screencast.connect(WebSocket, baseUrl, id, { Authorization: `Bearer ${env.token}` });
    try {
      const frame = await view.firstFrame();
      assert(frame.header?.type === 'frame', 'no frame');
    } finally {
      view.close();
    }
  });
}

cdp.close();
if (pwBrowser) await pwBrowser.close();
await endSession(cdpSession.id);
finish();

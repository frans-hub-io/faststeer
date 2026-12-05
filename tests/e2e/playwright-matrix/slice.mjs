import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { chromium } from 'playwright-core';
import { chromium as chromiumOld } from 'playwright-core-1.64';

const baseUrl = new URL(process.env.FASTSTEER_URL ?? 'http://127.0.0.1:18080');
const token = process.env.FASTSTEER_TOKEN ?? '';
const team = process.env.FASTSTEER_TEAM ?? 'web';
const namespace = process.env.FASTSTEER_SESSIONS_NAMESPACE ?? 'faststeer';
const kubectl = process.env.KUBECTL ?? 'kubectl';
const goneSeconds = Number(process.env.FASTSTEER_POD_GONE_SECONDS ?? '5');
const expectMinor = process.env.FASTSTEER_EXPECT_MINOR ?? '1.65';
const outDir = process.env.FASTSTEER_OUT_DIR ?? '';
const wsUrl = `${baseUrl.protocol === 'https:' ? 'wss' : 'ws'}://${baseUrl.host}/playwright`;

const sessionSelector = 'faststeer.franshub.io/session=true,faststeer.franshub.io/session-id';
const slotSelector = 'faststeer.franshub.io/slot=true';

let failures = 0;

function report(ok, name, detail) {
  if (!ok) failures += 1;
  const suffix = detail ? `: ${detail}` : '';
  console.log(`${ok ? 'ok' : 'not ok'} - ${name}${suffix}`);
}

async function step(name, fn) {
  try {
    await fn();
    report(true, name);
    return true;
  } catch (err) {
    report(false, name, err instanceof Error ? err.message.split('\n')[0] : String(err));
    return false;
  }
}

function assert(cond, message) {
  if (!cond) throw new Error(message);
}

function kube(args) {
  return execFileSync(kubectl, args, { encoding: 'utf8', timeout: 30000 });
}

function sessionPods() {
  const out = kube(['get', 'pods', '-n', namespace, '-l', sessionSelector, '-o', 'json']);
  return JSON.parse(out).items;
}

function slotLeases() {
  const out = kube(['get', 'leases', '-n', namespace, '-l', slotSelector, '-o', 'json']);
  return JSON.parse(out).items;
}

function rawUpgrade(headers) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: baseUrl.hostname,
      port: baseUrl.port,
      path: '/playwright?browser=chromium',
      method: 'GET',
      headers: {
        Host: baseUrl.host,
        Connection: 'Upgrade',
        Upgrade: 'websocket',
        'Sec-WebSocket-Version': '13',
        'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==',
        ...headers,
      },
      timeout: 30000,
    });
    req.on('response', (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('upgrade', (res, socket) => {
      socket.destroy();
      reject(new Error(`unexpected upgrade, status ${res.statusCode}`));
    });
    req.on('timeout', () => req.destroy(new Error('request timed out')));
    req.on('error', reject);
    req.end();
  });
}

function checkHardenedSpec(pod) {
  const spec = pod.spec;
  assert(spec.automountServiceAccountToken === false, 'automountServiceAccountToken is not false');
  assert(spec.serviceAccountName && spec.serviceAccountName !== 'default', 'pod uses the default service account');
  assert(!spec.hostNetwork && !spec.hostPID && !spec.hostIPC, 'host namespaces are shared');
  assert(spec.securityContext?.runAsNonRoot === true, 'pod runAsNonRoot is not true');
  assert(spec.securityContext?.seccompProfile?.type === 'RuntimeDefault', 'seccomp is not RuntimeDefault');
  const all = [...(spec.initContainers ?? []), ...spec.containers];
  assert(spec.containers.length >= 1, 'no containers');
  for (const c of all) {
    const sc = c.securityContext ?? {};
    assert(sc.allowPrivilegeEscalation === false, `${c.name}: allowPrivilegeEscalation is not false`);
    assert(sc.readOnlyRootFilesystem === true, `${c.name}: readOnlyRootFilesystem is not true`);
    assert((sc.capabilities?.drop ?? []).includes('ALL'), `${c.name}: capabilities are not dropped`);
    assert(!sc.privileged, `${c.name}: privileged`);
    assert(c.resources?.requests?.cpu && c.resources?.requests?.memory, `${c.name}: requests missing`);
    assert(c.resources?.limits?.cpu && c.resources?.limits?.memory, `${c.name}: limits missing`);
  }
  const shm = (spec.volumes ?? []).find((v) => v.name === 'shm');
  assert(shm?.emptyDir?.medium === 'Memory', '/dev/shm is not a memory emptyDir');
  const labels = pod.metadata.labels ?? {};
  assert(labels['app.kubernetes.io/managed-by'] === 'faststeer', 'managed-by label missing');
  assert(labels['faststeer.franshub.io/kind'] === 'playwright', 'kind label is not playwright');
  assert(labels['faststeer.franshub.io/team'] === team, 'team label mismatch');
}

async function waitGone(startedAt) {
  const deadline = startedAt + goneSeconds * 1000;
  for (;;) {
    const pods = sessionPods();
    const leases = slotLeases();
    if (pods.length === 0 && leases.length === 0) return Date.now() - startedAt;
    if (Date.now() > deadline) {
      throw new Error(`after ${goneSeconds}s: ${pods.length} pod(s) and ${leases.length} slot lease(s) remain`);
    }
    await sleep(200);
  }
}

console.log(`# broker ${baseUrl.origin}, namespace ${namespace}`);

await step('no token: 401 and no pod', async () => {
  const before = sessionPods().length;
  const res = await rawUpgrade({ 'User-Agent': 'Playwright/1.65.1 (x64; linux) node/22' });
  assert(res.status === 401, `status ${res.status}, body ${JSON.stringify(res.body.slice(0, 120))}`);
  await sleep(1000);
  assert(sessionPods().length === before, 'a pod was created');
  assert(slotLeases().length === 0, 'a slot lease was created');
});

await step('no token with the 1.65 client: connect fails with 401', async () => {
  let failed = false;
  try {
    const browser = await chromium.connect(wsUrl, { timeout: 30000 });
    await browser.close();
  } catch (err) {
    failed = true;
    assert(/401/.test(String(err.message)), `error does not mention 401: ${err.message.split('\n')[0]}`);
  }
  assert(failed, 'connect succeeded without a token');
  assert(sessionPods().length === 0, 'a pod was created');
});

await step(`1.64.1 client: raw upgrade gets 428 listing ${expectMinor}`, async () => {
  const res = await rawUpgrade({
    Authorization: `Bearer ${token}`,
    'X-FastSteer-Team': team,
    'User-Agent': 'Playwright/1.64.1 (x64; linux) node/22',
  });
  assert(res.status === 428, `status ${res.status}, body ${JSON.stringify(res.body.slice(0, 200))}`);
  assert(res.body.includes(expectMinor), `body does not list ${expectMinor}: ${JSON.stringify(res.body.slice(0, 200))}`);
  await sleep(1000);
  assert(sessionPods().length === 0, 'a pod was created');
});

await step('1.64.1 client: connect is refused with 428', async () => {
  let failed = false;
  try {
    const browser = await chromiumOld.connect(wsUrl, {
      headers: { Authorization: `Bearer ${token}`, 'X-FastSteer-Team': team },
      timeout: 30000,
    });
    await browser.close();
  } catch (err) {
    failed = true;
    assert(/428/.test(String(err.message)), `error does not mention 428: ${err.message.split('\n')[0]}`);
  }
  assert(failed, 'the 1.64.1 client connected');
  assert(sessionPods().length === 0, 'a pod was created');
});

let browser;
const connected = await step('1.65.1 client connects with a bearer token', async () => {
  browser = await chromium.connect(wsUrl, {
    headers: {
      Authorization: `Bearer ${token}`,
      'X-FastSteer-Team': team,
      'X-FastSteer-Ref': `slice-${Date.now()}`,
    },
    timeout: 120000,
  });
  assert(browser.isConnected(), 'browser is not connected');
});

if (connected) {
  await step('page renders and a screenshot is a PNG', async () => {
    const context = await browser.newContext({ viewport: { width: 640, height: 360 } });
    const page = await context.newPage();
    await page.setContent('<!doctype html><title>slice</title><h1 style="font:48px sans-serif">FastSteer slice</h1>');
    assert((await page.title()) === 'slice', 'unexpected page title');
    const png = await page.screenshot();
    assert(png.length > 1000, `screenshot has only ${png.length} bytes`);
    assert(png.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])), 'not a PNG');
    if (outDir) {
      mkdirSync(outDir, { recursive: true });
      writeFileSync(path.join(outDir, 'slice.png'), png);
    }
    await context.close();
  });

  await step('exactly one session pod exists with the hardened spec', async () => {
    const pods = sessionPods();
    assert(pods.length === 1, `${pods.length} session pods`);
    checkHardenedSpec(pods[0]);
    assert(slotLeases().length === 1, `${slotLeases().length} slot leases`);
  });

  const closedAt = Date.now();
  await browser.close();
  await step(`pod and slot lease are gone within ${goneSeconds}s of close`, async () => {
    const took = await waitGone(closedAt);
    console.log(`# gone after ${took} ms`);
  });
}

console.log(failures === 0 ? '# all checks passed' : `# ${failures} check(s) failed`);
process.exit(failures === 0 ? 0 : 1);

import { chromium } from 'playwright-core';
import {
  api, applyYaml, assert, brokerPositionManifest, cleanupFixtures, controlManifest, createCdpSession, endSession, env, finish,
  firstLine, kube, kubeTry, report, sessionPods, skip, sleep, step, wsBase,
} from '../../common/lib.mjs';
import { Cdp } from '../cdp.mjs';

const probe = `(async () => {
  const out = {};
  try {
    const res = await fetch('http://127.0.0.1:PORT/json/version');
    out.fetch = 'readable:' + (await res.text()).slice(0, 40);
  } catch (err) {
    out.fetch = 'blocked';
  }
  out.ws = await new Promise((resolve) => {
    try {
      const socket = new WebSocket('ws://127.0.0.1:PORT/devtools/browser/' + BROWSER_ID);
      socket.onopen = () => { resolve('open'); socket.close(); };
      socket.onerror = () => resolve('error');
      socket.onclose = () => resolve('closed');
      setTimeout(() => resolve('timeout'), 6000);
    } catch (err) {
      resolve('exception');
    }
  });
  return JSON.stringify(out);
})()`;

const session = await createCdpSession({ ref: 'fs-n13' });
const version = await api('GET', `/cdp/${session.id}/t/${session.token}/json/version`, { token: '' });
const browserId = new URL(version.json.webSocketDebuggerUrl).pathname.split('/').pop();

async function evaluateIn(cdp, sessionId, expression) {
  const res = await cdp.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId, 30000);
  assert(!res.error, `evaluate: ${res.error?.message}`);
  assert(!res.result.exceptionDetails, `evaluate threw: ${JSON.stringify(res.result.exceptionDetails ?? null).slice(0, 160)}`);
  return JSON.parse(res.result.result.value);
}

const PORTS = ['6000', '6665'];

async function probeAll(evaluate) {
  const outs = [];
  for (const port of PORTS) {
    outs.push({ port, ...(await evaluate(probe.replaceAll('PORT', port))) });
  }
  return outs;
}

const cdp = await Cdp.connect(session.urls.cdpWebSocket);
const { sessionId } = await cdp.openPage();

await step('FS-N13 page JavaScript cannot read the DevTools HTTP endpoint (CDP session, opaque origin)', async () => {
  const outs = await probeAll((p) => evaluateIn(cdp, sessionId, p.replace('BROWSER_ID', JSON.stringify(browserId))));
  for (const out of outs) assert(out.fetch === 'blocked', `port ${out.port}: fetch ${out.fetch}`);
});

await step('FS-N13 page JavaScript cannot open the DevTools socket (CDP session, opaque origin)', async () => {
  const outs = await probeAll((p) => evaluateIn(cdp, sessionId, p.replace('BROWSER_ID', JSON.stringify(browserId))));
  for (const out of outs) assert(out.ws !== 'open', `port ${out.port}: socket ${out.ws}`);
});

await step('FS-N13 the same holds from a page on a public origin', async () => {
  const nav = await cdp.send('Page.navigate', { url: env.publicUrl }, sessionId, 40000);
  assert(!nav.error && !nav.result.errorText, `navigation ${nav.error?.message ?? nav.result.errorText}`);
  const outs = await probeAll((p) => evaluateIn(cdp, sessionId, p.replace('BROWSER_ID', JSON.stringify(browserId))));
  for (const out of outs) assert(out.fetch === 'blocked' && out.ws !== 'open', `port ${out.port}: fetch ${out.fetch}, socket ${out.ws}`);
});

cdp.close();
await endSession(session.id);

let browser;
try {
  browser = await chromium.connect(`${wsBase}/playwright`, {
    headers: { Authorization: `Bearer ${env.token}`, 'X-FastSteer-Team': env.team },
    timeout: 120000,
  });
} catch (err) {
  report(false, 'FS-N13 Playwright session opens', firstLine(err));
}
if (browser) {
  await step('FS-N13 page JavaScript in a Playwright session cannot reach the DevTools ports on 127.0.0.1', async () => {
    const page = await browser.newPage();
    await page.goto(env.publicUrl, { timeout: 30000 });
    const outs = await probeAll(async (p) => JSON.parse(await page.evaluate(p.replace('BROWSER_ID', JSON.stringify('x')))));
    for (const out of outs) assert(out.fetch === 'blocked' && out.ws !== 'open', `port ${out.port}: fetch ${out.fetch}, socket ${out.ws}`);
  });
}

const playwrightHeaders = { Authorization: `Bearer ${env.token}`, 'X-FastSteer-Team': env.team };

function playwrightPodNames() {
  return new Set(sessionPods('faststeer.franshub.io/kind=playwright').map((p) => p.metadata.name));
}

async function waitRunning(namespace, name, seconds = 120) {
  const until = Date.now() + seconds * 1000;
  while (Date.now() < until) {
    const phase = kubeTry(['get', 'pod', name, '-n', namespace, '-o', 'jsonpath={.status.phase}']).out.trim();
    if (phase === 'Running') return;
    await sleep(1000);
  }
  throw new Error(`${namespace}/${name} is not running after ${seconds}s`);
}

function fetchFrom(namespace, pod, container, url) {
  const args = ['exec', '-n', namespace, pod];
  if (container) args.push('-c', container);
  args.push('--', '/bin/busybox', 'timeout', '8', '/bin/busybox', 'wget', '-q', '-T', '5', '-O', '-', url);
  return kubeTry(args);
}

const connectScript = `const net=require('net');const s=net.connect({host:process.argv[1],port:Number(process.argv[2]),timeout:5000});
s.on('connect',()=>{console.log('CONNECTED');process.exit(0)});
s.on('error',(e)=>{console.log('ERR '+e.code);process.exit(1)});
s.on('timeout',()=>{console.log('TIMEOUT');process.exit(1)});`;

if (!browser) {
  report(false, 'FS-N13 Playwright DevTools ports from other pods', 'no Playwright session');
} else if (!env.liveView) {
  skip('FS-N13 Playwright DevTools ports from other pods', 'the Playwright live view is off in this install');
} else if (!env.egressEnforced) {
  skip('FS-N13 Playwright DevTools ports from other pods', 'the CNI of this cluster does not enforce NetworkPolicy');
} else {
  const victimPod = sessionPods('faststeer.franshub.io/kind=playwright')[0];
  const victimIp = victimPod.status.podIP;
  const before = playwrightPodNames();
  let peer;
  try {
    peer = await chromium.connect(`${wsBase}/playwright`, { headers: playwrightHeaders, timeout: 120000 });
  } catch (err) {
    report(false, 'FS-N13 a second Playwright session opens', firstLine(err));
  }
  const peerName = [...playwrightPodNames()].find((n) => !before.has(n));
  applyYaml(controlManifest('fs-n13-control'));
  applyYaml(brokerPositionManifest('fs-n13-broker-position'));
  kube(['wait', '--for=condition=Ready', 'pod/fs-n13-control', '-n', env.sessionsNamespace, '--timeout=120s']);
  await waitRunning(env.namespace, 'fs-n13-broker-position');

  await step('FS-N13 the live-view Playwright pod declares the forwarded DevTools port 6665 and not 6000', async () => {
    const browserContainer = victimPod.spec.containers.find((c) => c.name === 'browser');
    const ports = (browserContainer.ports ?? []).map((p) => p.containerPort);
    assert(ports.includes(6665), `ports ${ports.join(', ')}`);
    assert(!ports.includes(6000), `ports ${ports.join(', ')}`);
    const browsersPath = (browserContainer.env ?? []).find((e) => e.name === 'PLAYWRIGHT_BROWSERS_PATH');
    assert(browsersPath?.value, 'PLAYWRIGHT_BROWSERS_PATH is not set');
  });

  await step('FS-N13 a pod in the broker position reaches the forwarded DevTools port 6665 of a Playwright pod', async () => {
    const res = fetchFrom(env.namespace, 'fs-n13-broker-position', 'c', `http://${victimIp}:6665/json/version`);
    assert(/"Browser"/.test(res.out), `no DevTools answer: ${res.out.trim().slice(0, 160)}`);
  });

  await step('FS-N13 Chrome DevTools port 6000 of a Playwright pod is closed even to the broker position', async () => {
    const res = fetchFrom(env.namespace, 'fs-n13-broker-position', 'c', `http://${victimIp}:6000/json/version`);
    assert(!/"Browser"/.test(res.out), `6000 answered: ${res.out.trim().slice(0, 160)}`);
  });

  for (const port of [6665, 6000]) {
    await step(`FS-N13 a pod in the sessions namespace that is not the broker cannot reach port ${port} of a Playwright pod`, async () => {
      const res = fetchFrom(env.sessionsNamespace, 'fs-n13-control', 'c', `http://${victimIp}:${port}/json/version`);
      assert(!/"Browser"/.test(res.out), `${port} answered: ${res.out.trim().slice(0, 160)}`);
    });
    await step(`FS-N13 a peer Playwright session pod cannot connect to port ${port} of another Playwright pod`, async () => {
      assert(peerName, 'no peer Playwright pod');
      const res = kubeTry(['exec', '-n', env.sessionsNamespace, peerName, '-c', 'browser', '--', 'node', '-e', connectScript, victimIp, String(port)]);
      assert(!res.out.includes('CONNECTED'), `connection result: ${res.out.trim()}`);
    });
  }

  await step('FS-N13 page JavaScript of a peer session cannot reach the DevTools ports of a Playwright pod', async () => {
    assert(peer, 'no peer Playwright session');
    const page = await peer.newPage();
    await page.goto(env.publicUrl, { timeout: 30000 });
    const outs = [];
    for (const port of ['6665', '6000']) {
      outs.push({ port, ...JSON.parse(await page.evaluate(probe.replaceAll('127.0.0.1', victimIp).replaceAll('PORT', port).replace('BROWSER_ID', JSON.stringify('x')))) });
    }
    for (const out of outs) assert(out.fetch === 'blocked' && out.ws !== 'open', `port ${out.port}: fetch ${out.fetch}, socket ${out.ws}`);
  });

  if (peer) await peer.close();
  kube(['delete', 'pod', 'fs-n13-broker-position', '-n', env.namespace, '--wait=false']);
  cleanupFixtures();
}

if (browser) await browser.close();

finish();

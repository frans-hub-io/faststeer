import { chromium } from 'playwright-core';
import { assert, createCdpSession, endSession, env, finish, firstLine, report, step, wsBase, api } from '../../common/lib.mjs';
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
  await browser.close();
}

finish();

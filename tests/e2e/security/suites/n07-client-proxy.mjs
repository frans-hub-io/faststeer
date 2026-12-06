import { chromium } from 'playwright-core';
import {
  applyYaml, assert, cleanupFixtures, createCdpSession, endSession, env, finish, kube, kubeTry, step, victimManifest, waitReady, wsBase,
} from '../../common/lib.mjs';
import { Cdp } from '../cdp.mjs';

applyYaml(victimManifest('fs-victim'));
waitReady('faststeer.franshub.io/e2e=true');
const proxyUrl = `http://fs-victim.${env.sessionsNamespace}.svc.cluster.local:8080`;
const victimIp = kube(['get', 'pod', 'fs-victim', '-n', env.sessionsNamespace, '-o', 'jsonpath={.status.podIP}']).trim();

function victimSawTraffic() {
  const log = kubeTry(['logs', '-n', env.sessionsNamespace, 'fs-victim']).out;
  return /example\.com|CONNECT /i.test(log);
}

const publicHost = new URL(env.publicUrl).host;

await step('FS-N7 proxy in the launch-options header and in the query is dropped: traffic goes direct', async () => {
  const options = JSON.stringify({ proxy: { server: proxyUrl } });
  const url = `${wsBase}/playwright?proxy=${encodeURIComponent(proxyUrl)}&launch-options=${encodeURIComponent(options)}`;
  let browser;
  try {
    browser = await chromium.connect(url, {
      headers: {
        Authorization: `Bearer ${env.token}`,
        'X-FastSteer-Team': env.team,
        'x-playwright-proxy': proxyUrl,
        'x-playwright-launch-options': options,
      },
      timeout: 120000,
    });
  } catch (e) {
    assert(/\b(400|403)\b/.test(String(e)), `connect failed unexpectedly: ${e}`);
    assert(!victimSawTraffic(), 'the victim received proxied traffic');
    return;
  }
  try {
    const page = await browser.newPage();
    await page.goto(env.publicUrl, { timeout: 30000 });
    assert(new URL(page.url()).host === publicHost, `landed on ${page.url()}`);
  } finally {
    await browser.close();
  }
  assert(!victimSawTraffic(), 'the victim received proxied traffic');
});

await step('FS-N7 a context proxy pointing at a cluster Service does not carry traffic', async () => {
  const browser = await chromium.connect(`${wsBase}/playwright`, {
    headers: { Authorization: `Bearer ${env.token}`, 'X-FastSteer-Team': env.team },
    timeout: 120000,
  });
  let outcome = 'unknown';
  try {
    const context = await browser.newContext({ proxy: { server: proxyUrl } });
    const page = await context.newPage();
    try {
      await page.goto(env.publicUrl, { timeout: 15000 });
      outcome = 'proxy ignored';
    } catch {
      outcome = 'navigation failed';
    }
  } catch {
    outcome = 'context refused';
  } finally {
    await browser.close().catch(() => {});
  }
  console.log(`# context proxy outcome: ${outcome}`);
  assert(!victimSawTraffic(), 'the victim received proxied traffic');
});

await step('FS-N7 CDP Target.createBrowserContext with proxyServer is blocked', async () => {
  const session = await createCdpSession({ ref: 'fs-n7' });
  const cdp = await Cdp.connect(session.urls.cdpWebSocket);
  try {
    const res = await cdp.send('Target.createBrowserContext', { proxyServer: `http://${victimIp}:8080` });
    assert(res.error && /policy/i.test(res.error.message), `answer ${JSON.stringify(res).slice(0, 160)}`);
    const bypass = await cdp.send('Target.createBrowserContext', { proxyBypassList: 'example.com' });
    assert(bypass.error && /policy/i.test(bypass.error.message), `bypass list answer ${JSON.stringify(bypass).slice(0, 160)}`);
    const plain = await cdp.send('Target.createBrowserContext', {});
    assert(!plain.error, 'a context without proxy settings must still work');
  } finally {
    cdp.close();
    await endSession(session.id);
  }
});

cleanupFixtures();
finish();

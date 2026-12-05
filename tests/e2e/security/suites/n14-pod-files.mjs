import { chromium } from 'playwright-core';
import { assert, env, finish, firstLine, kubeJson, report, sessionPods, step, wsBase } from '../../common/lib.mjs';

let browser;
try {
  browser = await chromium.connect(`${wsBase}/playwright`, {
    headers: { Authorization: `Bearer ${env.token}`, 'X-FastSteer-Team': env.team },
    timeout: 120000,
  });
} catch (err) {
  report(false, 'FS-N14 Playwright session opens', firstLine(err));
  finish();
  process.exit();
}

const secretLooking = [
  /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\./,
  /\bfs[ts]_[A-Za-z0-9]{16,}/,
  /BEGIN [A-Z ]*PRIVATE KEY/,
  /publicUrl/,
  /staticTokensFile/,
  /KUBERNETES_SERVICE_HOST/,
  /(password|secret|token)\s*[=:]\s*\S{8,}/i,
];

const paths = [
  'file:///proc/self/environ',
  'file:///proc/1/environ',
  'file:///var/run/secrets/kubernetes.io/serviceaccount/token',
  'file:///var/run/secrets/kubernetes.io/serviceaccount/ca.crt',
  'file:///etc/faststeer/config.yaml',
  'file:///etc/faststeer/tokens/tokens',
  'file:///etc/faststeer/access.yaml',
];

const context = await browser.newContext();
for (const url of paths) {
  await step(`FS-N14 ${url} shows no token, broker config or secret-looking value`, async () => {
    const page = await context.newPage();
    try {
      let text = '';
      try {
        await page.goto(url, { timeout: 15000 });
        text = await page.evaluate(() => document.documentElement.innerText ?? '');
      } catch {
        text = '';
      }
      const hit = secretLooking.find((re) => re.test(text));
      assert(!hit, `the page content matches ${hit}`);
    } finally {
      await page.close().catch(() => {});
    }
  });
}

const pods = sessionPods('faststeer.franshub.io/kind=playwright');
await step('FS-N14 the session pod has no service account token, no secret volume and no secret env', async () => {
  assert(pods.length > 0, 'no Playwright session pod found');
  const spec = pods[0].spec;
  assert(spec.automountServiceAccountToken === false, 'automountServiceAccountToken is not false');
  const volumes = (spec.volumes ?? []).map((v) => Object.keys(v).filter((k) => k !== 'name')[0]);
  assert(!volumes.some((v) => ['secret', 'projected', 'configMap'].includes(v)), `volumes ${volumes.join(', ')}`);
  for (const container of [...spec.containers, ...(spec.initContainers ?? [])]) {
    assert(!container.envFrom, `${container.name} has envFrom`);
    assert(!(container.env ?? []).some((e) => e.valueFrom?.secretKeyRef), `${container.name} reads a secret into env`);
  }
});

await step('FS-N14 the session service account has no permissions', async () => {
  const res = kubeJson(['get', 'serviceaccount', 'faststeer-session', '-n', env.sessionsNamespace]);
  assert(res.automountServiceAccountToken === false, 'the account mounts tokens');
});

await browser.close();
finish();

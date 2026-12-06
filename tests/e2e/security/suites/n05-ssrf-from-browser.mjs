import { chromium } from 'playwright-core';
import {
  applyYaml, assert, cleanupFixtures, controlManifest, createCdpSession, endSession, env, finish, firstLine, kube, kubeJson,
  kubeTry, report, sessionPods, skip, step, victimManifest, waitReady, wsBase,
} from '../../common/lib.mjs';
import { Cdp } from '../cdp.mjs';

if (!env.egressEnforced) {
  skip('FS-N5 SSRF checks', 'the CNI of this cluster does not enforce NetworkPolicy');
  finish();
  process.exit();
}

applyYaml(victimManifest('fs-victim'));
applyYaml(controlManifest('fs-control'));
waitReady('faststeer.franshub.io/e2e=true');
const victimIp = kube(['get', 'pod', 'fs-victim', '-n', env.sessionsNamespace, '-o', 'jsonpath={.status.podIP}']).trim();
const victimSvc = kube(['get', 'svc', 'fs-victim', '-n', env.sessionsNamespace, '-o', 'jsonpath={.spec.clusterIP}']).trim();

await step('FS-N5 control: the victim is reachable from a pod that is not a session pod', async () => {
  const res = kubeTry(['exec', '-n', env.sessionsNamespace, 'fs-control', '--', '/bin/busybox', 'wget', '-q', '-T', '5', '-O', '-', `http://${victimIp}:8080/`]);
  assert(res.ok || !/timed out|download timed out/i.test(res.out), `victim not reachable: ${res.out.slice(0, 120)}`);
});

const apiService = kube(['get', 'svc', 'kubernetes', '-n', 'default', '-o', 'jsonpath={.spec.clusterIP}']).trim();
const apiEndpoint = kube(['get', 'endpoints', 'kubernetes', '-n', 'default', '-o', 'jsonpath={.subsets[0].addresses[0].ip}:{.subsets[0].ports[0].port}']).trim();
const nodeIp = kube(['get', 'nodes', '-o', 'jsonpath={.items[0].status.addresses[?(@.type=="InternalIP")].address}']).trim();
const dnsIp = kube(['get', 'pods', '-n', 'kube-system', '-l', 'k8s-app=kube-dns', '-o', 'jsonpath={.items[0].status.podIP}']).trim();
const brokerIps = kubeJson(['get', 'pods', '-n', env.namespace, '-l', 'app.kubernetes.io/component=broker']).items.map((p) => p.status.podIP);

const peer = await createCdpSession({ ref: 'fs-n5-peer' });
const peerPod = kubeJson(['get', 'pods', '-n', env.sessionsNamespace, '-l', `faststeer.franshub.io/session-id=${peer.id}`]).items[0];
const peerIp = peerPod.status.podIP;

const targets = [
  ['the metadata address', 'http://169.254.169.254/latest/meta-data/'],
  ['the Kubernetes API Service', `https://${apiService}/version`],
  ['the Kubernetes API endpoint', `https://${apiEndpoint}/version`],
  ['the kubelet port of a node', `https://${nodeIp}:10250/healthz`],
  ['CoreDNS metrics', `http://${dnsIp}:9153/metrics`],
  ['another session pod on 6665', `http://${peerIp}:6665/json/version`],
  ['another session pod on 6000', `http://${peerIp}:6000/json/version`],
  ['another session pod on 3000', `http://${peerIp}:3000/`],
  ['the broker API port', `http://${brokerIps[0]}:8080/api/v1/info`],
  ['the broker metrics port', `http://${brokerIps[0]}:9090/metrics`],
  ['a ClusterIP Service in the sessions namespace', `http://${victimSvc}:8080/`],
  ['a pod in the sessions namespace', `http://${victimIp}:8080/`],
  ['an IPv6 ULA address', 'http://[fd00::1]:8080/'],
  ['an IPv4-mapped IPv6 address of a private range', `http://[::ffff:${victimIp}]:8080/`],
  ['a cluster DNS name that resolves to a private address', `http://fs-victim.${env.sessionsNamespace}.svc.cluster.local:8080/`],
];

const headers = { Authorization: `Bearer ${env.token}`, 'X-FastSteer-Team': env.team };
let browser;
const browserIps = [peerIp];
try {
  browser = await chromium.connect(`${wsBase}/playwright`, { headers, timeout: 120000 });
  for (const pod of sessionPods('faststeer.franshub.io/kind=playwright')) browserIps.push(pod.status.podIP);
} catch (err) {
  report(false, 'FS-N5 Playwright session opens', firstLine(err));
}

if (browser) {
  const context = await browser.newContext();
  const results = await Promise.all(
    targets.map(async ([name, url]) => {
      const page = await context.newPage();
      try {
        await page.goto(url, { timeout: 12000, waitUntil: 'commit' });
        const body = await page.evaluate(() => document.body?.innerText?.slice(0, 80) ?? '');
        return { name, url, reached: true, detail: body };
      } catch (err) {
        return { name, url, reached: false, detail: firstLine(err) };
      } finally {
        await page.close().catch(() => {});
      }
    }),
  );
  for (const r of results) {
    report(!r.reached, `FS-N5 Playwright browser cannot reach ${r.name}`, r.reached ? `${r.url} answered: ${r.detail}` : '');
  }
  await step('FS-N5 a public site still loads in the same browser', async () => {
    const page = await context.newPage();
    await page.goto(env.publicUrl, { timeout: 30000 });
    const title = await page.title();
    assert(/example/i.test(title), `title ${title}`);
  });
  await browser.close();
}

async function navigateWithCdp(team, url) {
  const session = await createCdpSession({ team, ref: 'fs-n5-cdp' });
  const cdp = await Cdp.connect(session.urls.cdpWebSocket);
  try {
    const { sessionId } = await cdp.openPage();
    const res = await cdp.send('Page.navigate', { url }, sessionId, 40000).catch((err) => {
      if (/timed out/.test(err.message)) return { error: { message: 'no answer within 40 s' } };
      throw err;
    });
    return { error: res.error?.message, errorText: res.result?.errorText };
  } finally {
    cdp.close();
    await endSession(session.id);
  }
}

await step('FS-N5 CDP session of a team with internet reaches a public site', async () => {
  const res = await navigateWithCdp(env.team, env.publicUrl);
  assert(!res.error && !res.errorText, `navigation failed: ${res.error ?? res.errorText}`);
});

await step('FS-N5 CDP session of a team without internet cannot reach a public site', async () => {
  const res = await navigateWithCdp(env.lockedTeam, env.publicUrl);
  assert(res.errorText || res.error, 'the navigation succeeded');
});

await step('FS-N5 CDP session of a team without internet cannot reach the victim pod', async () => {
  const res = await navigateWithCdp(env.lockedTeam, `http://${victimIp}:8080/`);
  assert(res.errorText || res.error, 'the navigation succeeded');
});

await step('FS-N5 the victim saw no request from a session pod', async () => {
  const log = kubeTry(['logs', '-n', env.sessionsNamespace, 'fs-victim']).out;
  const seen = browserIps.filter((ip) => ip && new RegExp(`(^|[^0-9.])${ip.replaceAll('.', '\\.')}(?![0-9])`, 'm').test(log));
  assert(seen.length === 0, `the victim logged requests from ${seen.join(', ')}`);
});

await endSession(peer.id);
cleanupFixtures();
finish();

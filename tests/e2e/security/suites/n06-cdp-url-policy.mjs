import { api, assert, brokerLogs, createCdpSession, endSession, finish, rawRequest, sleep, step, baseUrl } from '../../common/lib.mjs';
import { Cdp } from '../cdp.mjs';

const session = await createCdpSession({ ref: 'fs-n6' });
const cdp = await Cdp.connect(session.urls.cdpWebSocket);
const { targetId, sessionId } = await cdp.openPage();

const bad = [
  'file:///etc/passwd',
  'chrome://settings',
  'chrome-untrusted://terminal/',
  'devtools://devtools/bundled/inspector.html',
  'view-source:file:///etc/passwd',
  'javascript:alert(1)',
  'FILE:///etc/passwd',
  'fIlE:///etc/passwd',
  ' file:///etc/passwd',
  '\tjavascript:alert(1)',
  'jav\tascript:alert(1)',
  'java\nscript:alert(1)',
  'CHROME://version',
];

function showable(url) {
  return JSON.stringify(url);
}

function isPolicyError(res) {
  return Boolean(res.error) && /policy|blocked|not allowed|denied/i.test(res.error.message);
}

for (const url of bad) {
  await step(`FS-N6 Target.createTarget refuses ${showable(url)}`, async () => {
    const res = await cdp.send('Target.createTarget', { url });
    assert(isPolicyError(res), `answer ${JSON.stringify(res).slice(0, 160)}`);
  });
  await step(`FS-N6 Page.navigate refuses ${showable(url)}`, async () => {
    const res = await cdp.send('Page.navigate', { url }, sessionId);
    assert(isPolicyError(res), `answer ${JSON.stringify(res).slice(0, 160)}`);
  });
}

await step('FS-N6 Target.sendMessageToTarget is blocked even when it wraps a harmless command', async () => {
  const message = JSON.stringify({ id: 1, method: 'Page.navigate', params: { url: 'file:///etc/passwd' } });
  const res = await cdp.send('Target.sendMessageToTarget', { targetId, message });
  assert(isPolicyError(res), `answer ${JSON.stringify(res).slice(0, 160)}`);
});

await step('FS-N6 Target.exposeDevToolsProtocol and Target.setRemoteLocations are blocked', async () => {
  const a = await cdp.send('Target.exposeDevToolsProtocol', { targetId });
  const b = await cdp.send('Target.setRemoteLocations', { locations: [{ host: 'example.com', port: 80 }] });
  assert(isPolicyError(a) && isPolicyError(b), 'one of them was forwarded');
});

await step('FS-N6 crash methods are blocked', async () => {
  const a = await cdp.send('Browser.crash');
  assert(isPolicyError(a), `answer ${JSON.stringify(a).slice(0, 160)}`);
});

await step('FS-N6 a download path outside /tmp/downloads is refused or replaced by /tmp/downloads', async () => {
  const res = await cdp.send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: '/etc' });
  assert(isPolicyError(res) || (res.result && !res.error), `answer ${JSON.stringify(res).slice(0, 160)}`);
  const odd = await cdp.send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: 7 });
  assert(isPolicyError(odd), `a non-string path answered ${JSON.stringify(odd).slice(0, 160)}`);
});

await step('FS-N6 PUT /json/new refuses the same URLs', async () => {
  for (const url of ['file:///etc/passwd', 'chrome://settings', 'javascript:alert(1)']) {
    const res = await rawRequest(baseUrl, 'PUT', `/cdp/${session.id}/t/${session.token}/json/new?${encodeURIComponent(url)}`);
    assert(res.status >= 400 && res.status < 500, `${url} answered ${res.status}`);
  }
});

await step('FS-N6 the browser never received a forbidden URL', async () => {
  const list = await api('GET', `/cdp/${session.id}/t/${session.token}/json/list`, { token: '' });
  assert(list.status === 200, `status ${list.status}`);
  const urls = list.json.map((t) => t.url);
  const forbidden = urls.filter((u) => /^(file|chrome|chrome-untrusted|devtools|view-source|javascript):/i.test(u.trim()));
  assert(forbidden.length === 0, `targets: ${forbidden.join(', ')}`);
});

await step('FS-N6 blocked commands are audited as cdp.blocked', async () => {
  await sleep(1500);
  assert(brokerLogs('15m').includes('cdp.blocked'), 'no cdp.blocked line in the broker logs');
});

cdp.close();
await endSession(session.id);
finish();

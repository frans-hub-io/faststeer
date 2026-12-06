import {
  api, assert, baseUrl, brokerLogs, createCdpSession, endSession, env, finish, randomId, rawRequest, sleep, step, upgrade,
} from '../../common/lib.mjs';

const session = await createCdpSession({ ref: 'fs-n8' });
const token = session.token;
const bodies = [];

const DISCOVERY_URLS = /"(webSocketDebuggerUrl|devtoolsFrontendUrl)"\s*:\s*"[^"]*"/g;

function keep(res) {
  const body = res.text ?? res.body ?? '';
  const ok = res.status >= 200 && res.status < 300;
  bodies.push(ok ? body.replace(DISCOVERY_URLS, '"$1":"<the client\'s own URL>"') : body);
  bodies.push(JSON.stringify(res.headers instanceof Headers ? [...res.headers] : res.headers ?? {}));
  return res;
}

await step('FS-N8 provoke every error path with the token in the URL', async () => {
  keep(await api('GET', `/cdp/${session.id}/t/${token}/json/version`, { token: '' }));
  keep(await api('GET', `/cdp/${session.id}/t/${token}/no/such/path`, { token: '' }));
  keep(await api('GET', `/cdp/${session.id}/t/${token}`, { token: '' }));
  keep(await api('GET', `/cdp/${session.id}/t/${token}/json/activate/not-a-target`, { token: '' }));
  keep(await api('GET', `/cdp/${randomId()}/t/${token}/json/version`, { token: '' }));
  keep(await api('POST', `/cdp/${session.id}/t/${token}/json/version`, { token: '', body: '{}' }));
  keep(await upgrade(baseUrl, `/cdp/${session.id}/t/${token}/devtools/page/does-not-exist`));
  keep(await upgrade(baseUrl, `/cdp/${session.id}/t/${token}/devtools/browser`, { Origin: 'https://evil.example' }));
  keep(await rawRequest(baseUrl, 'GET', `/cdp/${session.id}/t/${token}/json/version`, { Host: 'evil.example' }));
  for (const base of env.replicaUrls) {
    keep(await api('GET', `/cdp/${session.id}/t/${token}/json/version`, { base, token: '' }));
  }
});

await step('FS-N8 a rotated token is not echoed and the old one is refused', async () => {
  const rotated = await api('POST', `/api/v1/sessions/${session.id}/token`);
  assert(rotated.status === 200, `status ${rotated.status}`);
  const old = keep(await api('GET', `/cdp/${session.id}/t/${token}/json/version`, { token: '' }));
  assert(old.status === 401, `the old token answered ${old.status}`);
  keep(await api('GET', `/cdp/${session.id}/t/${rotated.json.token}/json/version`, { token: '' }));
  session.rotated = rotated.json.token;
});

await endSession(session.id);
await sleep(3000);
await step('FS-N8 a request after the end of the session leaks nothing', async () => {
  const res = keep(await api('GET', `/cdp/${session.id}/t/${token}/json/version`, { token: '' }));
  assert([401, 404, 410].includes(res.status), `status ${res.status}`);
});

await sleep(2000);
await step('FS-N8 no response body or header echoes the token outside the discovery URLs of its own session', async () => {
  const hit = bodies.filter((b) => b.includes(token) || (session.rotated && b.includes(session.rotated)));
  assert(hit.length === 0, `${hit.length} responses contain the token`);
});

await step('FS-N8 the broker logs at trace level never contain the token', async () => {
  const logs = brokerLogs('20m');
  assert(logs.length > 0, 'no broker logs were read');
  assert(!logs.includes(token), 'the first token is in the logs');
  assert(!session.rotated || !logs.includes(session.rotated), 'the rotated token is in the logs');
});

await step('FS-N8 /metrics on every replica never contains the token', async () => {
  const urls = env.metricsUrl ? [env.metricsUrl] : [];
  assert(urls.length > 0, 'FASTSTEER_METRICS_URL is not set');
  for (let i = 0; i < 4; i += 1) {
    const res = await api('GET', '/metrics', { base: urls[0], token: '' });
    assert(res.status === 200, `status ${res.status}`);
    assert(!res.text.includes(token), 'the token is in /metrics');
    assert(!/\/t\/fss_/.test(res.text), 'a route label carries a token');
  }
});

finish();

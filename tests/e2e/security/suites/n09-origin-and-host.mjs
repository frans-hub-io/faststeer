import {
  api, assert, baseUrl, createCdpSession, endSession, env, finish, rawRequest, sessionPods, skip, step, upgrade,
} from '../../common/lib.mjs';

const evil = 'https://evil.example';
const allowMissing = process.env.FASTSTEER_ALLOW_MISSING_ROUTES === '1';
const session = await createCdpSession({ ref: 'fs-n9' });
const podNames = () => new Set(sessionPods().map((p) => p.metadata.name));
const createdByRefusals = [];
const auth = { Authorization: `Bearer ${env.token}` };

const sockets = [
  ['/playwright', { ...auth, 'X-FastSteer-Team': env.team }],
  ['/cdp', { ...auth, 'X-FastSteer-Team': env.team }],
  [`/cdp/${session.id}/devtools/browser`, auth],
  [`/cdp/${session.id}/t/${session.token}/devtools/browser`, {}],
  [`/cdp/${session.id}/t/${session.token}/devtools/page/any`, {}],
  [`/api/v1/sessions/${session.id}/screencast`, auth],
];

for (const [path, headers] of sockets) {
  const shown = path.replace(session.token, '<token>');
  let baseline;
  await step(`FS-N9 ${shown} answers without an Origin header`, async () => {
    baseline = await upgrade(baseUrl, path, headers);
    assert(baseline.status !== 403 && baseline.status !== 421, `baseline status ${baseline.status}`);
  });
  if (baseline && baseline.status === 404 && path.endsWith('/screencast') && allowMissing) {
    skip(`FS-N9 ${shown} refuses a foreign Origin`, 'the live view socket is not implemented in this build');
    continue;
  }
  const beforeRefusals = podNames();
  await step(`FS-N9 ${shown} refuses a foreign Origin with 403`, async () => {
    const res = await upgrade(baseUrl, path, { ...headers, Origin: evil });
    assert(!res.upgraded && res.status === 403, `status ${res.status}`);
  });
  await step(`FS-N9 ${shown} refuses a foreign Host with 421`, async () => {
    const res = await upgrade(baseUrl, path, { ...headers, Host: 'evil.example' });
    assert(!res.upgraded && res.status === 421, `status ${res.status}`);
  });
  for (const name of podNames()) {
    if (!beforeRefusals.has(name)) createdByRefusals.push(`${name} (${shown})`);
  }
}

await step('FS-N9 /mcp refuses a foreign Origin', async () => {
  const probe = await rawRequest(baseUrl, 'POST', '/mcp', { ...auth, 'Content-Type': 'application/json' }, '{}');
  if (probe.status === 404 && allowMissing) {
    console.log('# /mcp is not implemented in this build');
    return;
  }
  assert(probe.status !== 404, '/mcp answered 404');
  const res = await rawRequest(baseUrl, 'POST', '/mcp', { ...auth, 'Content-Type': 'application/json', Origin: evil }, '{}');
  assert(res.status === 403, `status ${res.status}`);
});

await step('FS-N9 REST refuses a foreign Host with 421', async () => {
  const res = await rawRequest(baseUrl, 'GET', '/api/v1/info', { ...auth, Host: 'evil.example' });
  assert(res.status === 421, `status ${res.status}`);
});

await step('FS-N9 the CDP HTTP routes refuse a foreign Host with 421', async () => {
  const res = await rawRequest(baseUrl, 'GET', `/cdp/${session.id}/t/${session.token}/json/version`, { Host: 'evil.example' });
  assert(res.status === 421, `status ${res.status}`);
});

await step('FS-N9 an allowed Host still works', async () => {
  const res = await api('GET', '/api/v1/info');
  assert(res.status === 200, `status ${res.status}`);
});

await step('FS-N9 refused handshakes created no pod', async () => {
  assert(createdByRefusals.length === 0, `new pods: ${createdByRefusals.join(', ')}`);
});

await endSession(session.id);
finish();

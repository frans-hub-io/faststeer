import { api, assert, baseUrl, createCdpSession, endSession, finish, kubeJson, env, sessionPods, step, upgrade } from '../../common/lib.mjs';

const session = await createCdpSession({ ref: 'fs-n10' });
const podsBefore = sessionPods().length;
const leasesBefore = kubeJson(['get', 'leases', '-n', env.sessionsNamespace, '-l', 'faststeer.franshub.io/slot=true']).items.length;

await step('FS-N10 /playwright without a token answers 401', async () => {
  const res = await upgrade(baseUrl, '/playwright');
  assert(!res.upgraded && res.status === 401, `status ${res.status}`);
});

await step('FS-N10 /playwright with a wrong token answers 401', async () => {
  const res = await upgrade(baseUrl, '/playwright', { Authorization: 'Bearer fst_not-a-token' });
  assert(!res.upgraded && res.status === 401, `status ${res.status}`);
});

await step('FS-N10 /cdp without a token answers 401', async () => {
  const res = await upgrade(baseUrl, '/cdp');
  assert(!res.upgraded && res.status === 401, `status ${res.status}`);
});

await step('FS-N10 /cdp/json/version without a token answers 401 or 404', async () => {
  const res = await api('GET', '/cdp/json/version', { token: '' });
  assert([401, 404].includes(res.status), `status ${res.status}`);
});

await step('FS-N10 /cdp/{id}/json/version without a token answers 401 or 404', async () => {
  const res = await api('GET', `/cdp/${session.id}/json/version`, { token: '' });
  assert([401, 404].includes(res.status), `status ${res.status}`);
});

await step('FS-N10 /cdp/{id}/devtools/browser without a token answers 401 or 404', async () => {
  const res = await upgrade(baseUrl, `/cdp/${session.id}/devtools/browser`);
  assert(!res.upgraded && [401, 404].includes(res.status), `status ${res.status}`);
});

await step('FS-N10 the session list and creation need a token', async () => {
  const list = await api('GET', '/api/v1/sessions', { token: '' });
  assert(list.status === 401, `list answered ${list.status}`);
  const create = await api('POST', '/api/v1/sessions', { token: '', body: { kind: 'cdp', team: env.team } });
  assert(create.status === 401, `create answered ${create.status}`);
});

await step('FS-N10 the pod and slot counts did not change', async () => {
  assert(sessionPods().length === podsBefore, 'the pod count changed');
  const leases = kubeJson(['get', 'leases', '-n', env.sessionsNamespace, '-l', 'faststeer.franshub.io/slot=true']).items.length;
  assert(leases === leasesBefore, 'the slot lease count changed');
});

await endSession(session.id);
finish();

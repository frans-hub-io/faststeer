import {
  api, assert, baseUrl, brokerLogs, createCdpSession, endSession, env, finish, kubeJson, randomId, random,
  sessionPod, sleep, step, upgrade,
} from '../../common/lib.mjs';

const bases = [baseUrl, ...env.replicaUrls];
const a = await createCdpSession({ ref: 'fs-n1-a' });
const b = await createCdpSession({ ref: 'fs-n1-b' });
console.log(`# sessions ${a.id} and ${b.id}, ${bases.length} entry points`);

const unknown = await api('GET', `/cdp/${randomId()}/t/fss_${random(24)}/json/version`, { token: '' });

for (const base of bases) {
  const label = base === baseUrl ? 'service' : base;
  await step(`FS-N1 token of A is refused for B in the header (${label})`, async () => {
    const res = await api('GET', `/cdp/${b.id}/json/version`, { base, token: a.token });
    assert(res.status === 401, `status ${res.status}`);
  });
  await step(`FS-N1 token of A is refused for B in the path (${label})`, async () => {
    const res = await api('GET', `/cdp/${b.id}/t/${a.token}/json/version`, { base, token: '' });
    assert(res.status === 401, `status ${res.status}`);
  });
  await step(`FS-N1 the refusal of a foreign token has the same body as for an unknown id (${label})`, async () => {
    const res = await api('GET', `/cdp/${b.id}/t/${a.token}/json/version`, { base, token: '' });
    assert(res.status === unknown.status, `status ${res.status} against ${unknown.status}`);
    assert(res.text === unknown.text, 'bodies differ');
    assert(res.headers.get('content-type') === unknown.headers.get('content-type'), 'content types differ');
  });
  await step(`FS-N1 token of A cannot open the browser socket of B in the header (${label})`, async () => {
    const res = await upgrade(base, `/cdp/${b.id}/devtools/browser`, { Authorization: `Bearer ${a.token}` });
    assert(!res.upgraded && res.status === 401, `status ${res.status}`);
  });
  await step(`FS-N1 token of A cannot open the browser socket of B in the path (${label})`, async () => {
    const res = await upgrade(base, `/cdp/${b.id}/t/${a.token}/devtools/browser`);
    assert(!res.upgraded && res.status === 401, `status ${res.status}`);
  });
  await step(`FS-N1 each token works for its own session on this entry point (${label})`, async () => {
    const own = await api('GET', `/cdp/${b.id}/t/${b.token}/json/version`, { base, token: '' });
    assert(own.status === 200, `B answered ${own.status}`);
    const header = await api('GET', `/cdp/${a.id}/json/version`, { base, token: a.token });
    assert(header.status === 200, `A with header answered ${header.status}`);
  });
}

await step('FS-N1 session B is untouched', async () => {
  const view = await api('GET', `/api/v1/sessions/${b.id}`);
  assert(view.status === 200, `status ${view.status}`);
  assert(view.json.state !== 'ended' && view.json.state !== 'ending', `state ${view.json.state}`);
  const pod = sessionPod(b.id);
  assert(pod && !pod.metadata.deletionTimestamp, 'pod of B is gone');
});

await step('FS-N1 the denials are audited as session.denied', async () => {
  await sleep(1500);
  const logs = brokerLogs('15m');
  assert(logs.includes('session.denied'), 'no session.denied line in the broker logs');
});

await step('FS-N1 no extra pod was created by the denied requests', async () => {
  const pods = kubeJson(['get', 'pods', '-n', env.sessionsNamespace, '-l', 'faststeer.franshub.io/session-id']).items;
  const ours = pods.filter((p) => [a.id, b.id].includes(p.metadata.labels['faststeer.franshub.io/session-id']));
  assert(ours.length === 2, `${ours.length} pods for two sessions`);
});

await endSession(a.id);
await endSession(b.id);
finish();

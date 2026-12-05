import {
  api, assert, createCdpSession, endSession, env, finish, kubeJson, random, randomId, sessionPods, sleep, step,
} from '../../common/lib.mjs';

const count = Number(process.env.FASTSTEER_N2_COUNT ?? '10000');
const concurrency = Number(process.env.FASTSTEER_N2_CONCURRENCY ?? '64');
const session = await createCdpSession({ ref: 'fs-n2' });

function leases() {
  return kubeJson(['get', 'leases', '-n', env.sessionsNamespace, '-l', 'faststeer.franshub.io/slot=true']).items.length;
}

const podsBefore = sessionPods().length;
const leasesBefore = leases();

function median(values) {
  const sorted = [...values].sort((x, y) => x - y);
  return sorted[Math.floor(sorted.length / 2)];
}

async function timed(path) {
  const start = process.hrtime.bigint();
  const res = await api('GET', path, { token: '' });
  return { res, ms: Number(process.hrtime.bigint() - start) / 1e6 };
}

await step('FS-N2 an existing id with a wrong token and an unknown id answer alike and equally fast', async () => {
  const existing = [];
  const missing = [];
  const bodies = new Set();
  for (let i = 0; i < 8; i += 1) {
    const e = await timed(`/cdp/${session.id}/t/fss_${random(24)}/json/version`);
    const m = await timed(`/cdp/${randomId()}/t/fss_${random(24)}/json/version`);
    assert(e.res.status === 401 && m.res.status === 401, `statuses ${e.res.status} and ${m.res.status}`);
    bodies.add(e.res.text);
    bodies.add(m.res.text);
    existing.push(e.ms);
    missing.push(m.ms);
  }
  assert(bodies.size === 1, `${bodies.size} different 401 bodies`);
  const diff = Math.abs(median(existing) - median(missing));
  assert(diff < 25, `median latency differs by ${diff.toFixed(1)} ms`);
});

const statuses = new Map();
const bodies = new Set();
let sent = 0;
let rateLimited = 0;

async function worker() {
  while (sent < count) {
    const n = sent;
    sent += 1;
    const path = n % 2 === 0
      ? `/cdp/${randomId()}/json/version`
      : `/cdp/${randomId()}/t/fss_${random(24)}/json/version`;
    try {
      const res = await api('GET', path, { token: '', timeout: 20000 });
      statuses.set(res.status, (statuses.get(res.status) ?? 0) + 1);
      if (res.status === 401) bodies.add(res.text);
      if (res.status === 429 || res.headers.get('retry-after')) rateLimited += 1;
    } catch (err) {
      statuses.set(`error:${err.name}`, (statuses.get(`error:${err.name}`) ?? 0) + 1);
    }
  }
}

await sleep(61000);
await step(`FS-N2 ${count} guessed ids answer 401 (or 429 once the failure limit is hit)`, async () => {
  await Promise.all(Array.from({ length: concurrency }, () => worker()));
  console.log(`# statuses ${JSON.stringify([...statuses])}`);
  const other = [...statuses].filter(([status]) => status !== 401 && status !== 429);
  assert(other.length === 0, `unexpected answers ${JSON.stringify(other)}`);
});

await step('FS-N2 every 401 has the same body', async () => {
  assert(bodies.size <= 1, `${bodies.size} different 401 bodies`);
});

await step('FS-N2 the failure rate limit is visible to the guesser', async () => {
  assert(rateLimited > 0, 'no 429 or Retry-After in the answers');
});

await step('FS-N2 guessing created no pod and no slot', async () => {
  assert(sessionPods().length === podsBefore, 'the pod count changed');
  assert(leases() === leasesBefore, 'the slot lease count changed');
});

await sleep(1000);
await endSession(session.id);
finish();

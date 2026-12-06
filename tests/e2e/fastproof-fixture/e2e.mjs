import { randomBytes } from 'node:crypto';
import { api, assert, env, finish, kubeTry, sessionPod, sleep, step } from '../common/lib.mjs';
import { GRID_KINDS } from './server.mjs';

const fixture = process.env.FASTSTEER_FASTPROOF_FIXTURE_URL ?? 'http://127.0.0.1:18090';
const project = process.env.FASTSTEER_FASTPROOF_PROJECT ?? 'e2e';
const fastproofToken = process.env.FASTSTEER_FASTPROOF_TOKEN ?? '';

function traceparent() {
  const traceId = randomBytes(16).toString('hex');
  return { traceId, parent: `00-${traceId}-${randomBytes(8).toString('hex')}-01` };
}

async function fixtureRequests() {
  const res = await fetch(`${fixture}/_fixture/requests`, { signal: AbortSignal.timeout(10000) });
  assert(res.ok, `fixture answered ${res.status}`);
  return (await res.json()).items;
}

function itemsFor(requests, traceId) {
  const out = [];
  for (const r of requests) {
    for (const [index, item] of (r.items ?? []).entries()) {
      const refused = (r.answer?.rejected ?? []).some((x) => x.index === index);
      if (String(item.traceId ?? '').toLowerCase() === traceId && r.status === 200 && !refused) out.push({ request: r, index, item });
    }
  }
  return out;
}

async function createTraced(tp, ref) {
  const res = await api('POST', '/api/v1/sessions', {
    headers: { traceparent: tp },
    body: { kind: 'cdp', team: env.team, browser: 'chromium', ttl: { idleSeconds: 300, maxSeconds: 900 }, ref, wait: true, waitSeconds: 90 },
    timeout: 120000,
  });
  assert(res.status === 201, `create session answered ${res.status}: ${res.text.slice(0, 200)}`);
  return { id: res.json.session.id, token: res.json.token };
}

async function endedView(id, seconds = 90) {
  const until = Date.now() + seconds * 1000;
  let last;
  while (Date.now() < until) {
    const res = await api('GET', `/api/v1/sessions/${id}`);
    if (res.status === 200) {
      last = res.json;
      if (last.state === 'ended') return last;
    } else if (res.status === 404) {
      const list = await api('GET', '/api/v1/sessions?ended=true&limit=200');
      const found = (list.json?.items ?? []).find((s) => s.id === id);
      if (found?.state === 'ended') return found;
    }
    await sleep(1000);
  }
  throw new Error(`session ${id} did not end within ${seconds}s (last state ${last?.state ?? 'unknown'})`);
}

async function waitForItems(traceId, seconds) {
  const until = Date.now() + seconds * 1000;
  for (;;) {
    const found = itemsFor(await fixtureRequests(), traceId);
    if (found.length > 0 || Date.now() > until) return found;
    await sleep(1000);
  }
}

await fetch(`${fixture}/_fixture/requests`, { method: 'DELETE', signal: AbortSignal.timeout(10000) });

const crashed = traceparent();
let crashedSession;
let crashedView;

await step('FS-R43 a CDP session that carried a traceparent ends abnormally when its browser exits', async () => {
  crashedSession = await createTraced(crashed.parent, 'fs-r43-crash');
  const pod = sessionPod(crashedSession.id);
  assert(pod, 'no session pod');
  const res = kubeTry(['exec', '-n', env.sessionsNamespace, pod.metadata.name, '-c', 'browser', '--', '/bin/sh', '-c', 'kill -TERM 1']);
  assert(res.ok || /terminated|exit code|137|143/i.test(res.out), `kill failed: ${res.out.trim().slice(0, 160)}`);
  crashedView = await endedView(crashedSession.id);
  assert(['crashed', 'oom_killed', 'startup_timeout', 'node_lost', 'evicted'].includes(crashedView.endReason),
    `the session ended with ${crashedView.endReason}, which sends no signal`);
});

let found = [];
await step('FS-R43 exactly one grid signal with the trace id reaches FastProof', async () => {
  assert(crashedView, 'no abnormal end to report');
  found = await waitForItems(crashed.traceId, 90);
  assert(found.length === 1, `${found.length} signal(s) carry the trace id`);
  const { request, index, item } = found[0];
  assert(request.project === project, `project ${request.project}, expected ${project}`);
  assert(request.authorized, 'the push did not carry the FastProof token');
  assert(request.status === 200, `the fixture answered ${request.status}: ${JSON.stringify(request.answer).slice(0, 200)}`);
  assert(!(request.answer?.rejected ?? []).some((r) => r.index === index), `the item was refused: ${JSON.stringify(request.answer.rejected)}`);
  assert(item.source === 'grid', `source ${item.source}`);
  assert(GRID_KINDS.includes(item.kind), `kind ${item.kind}`);
  assert(item.traceId === crashed.traceId, `traceId ${item.traceId}`);
});

await step('FS-R43 the signal carries no token', async () => {
  assert(found.length === 1, 'no signal to inspect');
  const body = found[0].request.body;
  for (const [name, secret] of [
    ['the session token', crashedSession?.token],
    ['the API token', env.token],
    ['the FastProof token', fastproofToken],
  ]) {
    if (secret) assert(!body.includes(secret), `the signal body contains ${name}`);
  }
  assert(!/\bfs[st]_[A-Za-z0-9]/.test(body), 'the signal body contains a FastSteer token prefix');
  assert(!/bearer|authorization/i.test(body), 'the signal body mentions an authorization header');
});

const normal = traceparent();
await step('FS-R43 a session with a traceparent that ends normally sends no signal', async () => {
  const s = await createTraced(normal.parent, 'fs-r43-normal');
  const del = await api('DELETE', `/api/v1/sessions/${s.id}`);
  assert(del.status === 202 || del.status === 204, `end answered ${del.status}`);
  const view = await endedView(s.id);
  assert(view.endReason === 'ended_by_user', `end reason ${view.endReason}`);
  const items = await waitForItems(normal.traceId, 15);
  assert(items.length === 0, `${items.length} signal(s) for a normal end`);
});

finish();

import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { createFixture, validatePush } from './server.mjs';

const token = 'fp-test-token';
const trace = '4bf92f3577b34da6a3ce929d0e0e4736';
let server;
let base;

before(async () => {
  server = createFixture({ token });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(() => server.close());

function push(body, headers = {}) {
  return fetch(`${base}/api/v1/projects/e2e/signals`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
}

const signal = (extra = {}) => ({ traceId: trace, source: 'grid', kind: 'session_crashed', at: new Date().toISOString(), ...extra });

test('accepts a grid signal addressed by trace id and records it', async () => {
  await fetch(`${base}/_fixture/requests`, { method: 'DELETE' });
  const res = await push({ items: [signal({ detail: { reason: 'crashed', team: 'web', durationSeconds: 3 } })] });
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { accepted: 1, matched: 0, pending: 1, rejected: [] });
  const seen = await (await fetch(`${base}/_fixture/requests`)).json();
  assert.equal(seen.items.length, 1);
  assert.equal(seen.items[0].project, 'e2e');
  assert.equal(seen.items[0].authorized, true);
  assert.equal(seen.items[0].items[0].traceId, trace);
});

test('refuses a missing or wrong token with 401', async () => {
  assert.equal((await push({ items: [signal()] }, { Authorization: 'Bearer nope' })).status, 401);
  assert.equal((await push({ items: [signal()] }, { Authorization: '' })).status, 401);
});

test('refuses unknown fields, wrong sources and bad shapes with 400', async () => {
  for (const body of [
    { items: [signal()], extra: 1 },
    { items: [signal({ sessionToken: 'x' })] },
    { items: [signal({ source: 'mock' })] },
    { items: [signal({ at: 'yesterday' })] },
    { items: [] },
    { items: [signal({ detail: ['a'] })] },
    'not json',
  ]) {
    const res = await push(body);
    assert.equal(res.status, 400, JSON.stringify(body));
  }
});

test('refuses a body that is not JSON by media type', async () => {
  assert.equal((await push({ items: [signal()] }, { 'Content-Type': 'text/plain' })).status, 415);
});

test('refuses items the way FastProof does', () => {
  const now = Date.now();
  const { rejected } = validatePush(
    JSON.stringify({
      items: [
        signal({ kind: 'browser_crashed' }),
        signal({ traceId: 'abc' }),
        signal({ traceId: '0'.repeat(32) }),
        signal({ at: new Date(now - 8 * 24 * 3600 * 1000).toISOString() }),
        signal({ at: new Date(now + 3600 * 1000).toISOString() }),
        signal({ detail: { nested: { a: 1 } } }),
        signal({ detail: { big: 'x'.repeat(5000) } }),
        signal({ traceId: undefined }),
        signal({ traceId: trace.toUpperCase() }),
        signal({ kind: 'oom_killed', source: 'k8s' }),
      ],
    }),
    now,
  );
  assert.deepEqual(rejected, [
    { index: 0, code: 'unknown_kind' },
    { index: 1, code: 'bad_address' },
    { index: 2, code: 'bad_address' },
    { index: 3, code: 'too_old' },
    { index: 4, code: 'too_old' },
    { index: 5, code: 'detail_too_large' },
    { index: 6, code: 'detail_too_large' },
    { index: 7, code: 'bad_address' },
  ]);
});

test('accepts every grid kind FastSteer sends', () => {
  for (const kind of ['session_crashed', 'browser_oom', 'startup_timeout', 'node_lost', 'evicted']) {
    assert.deepEqual(validatePush(JSON.stringify({ items: [signal({ kind })] })).rejected, [], kind);
  }
});

test('answers 404 elsewhere and 405 for other methods', async () => {
  assert.equal((await fetch(`${base}/api/v1/projects/e2e/launches`)).status, 404);
  assert.equal((await fetch(`${base}/api/v1/projects/e2e/signals`)).status, 405);
});

test('refuses a duplicate (same source, kind, at and trace id) like FastProof', async () => {
  await fetch(`${base}/_fixture/requests`, { method: 'DELETE' });
  const one = signal({ at: new Date(Date.now() - 1000).toISOString() });
  assert.deepEqual((await (await push({ items: [one] })).json()).rejected, []);
  assert.deepEqual((await (await push({ items: [one] })).json()).rejected, [{ index: 0, code: 'duplicate' }]);
  assert.deepEqual((await (await push({ items: [{ ...one, kind: 'browser_oom' }] })).json()).rejected, []);
});

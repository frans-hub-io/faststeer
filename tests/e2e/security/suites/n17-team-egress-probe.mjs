import { api, assert, createCdpSession, endSession, env, finish, skip, sleep, step } from '../../common/lib.mjs';

if (!env.egressEnforced) {
  skip('FS-K01 per-team egress verification', 'the CNI of this cluster does not enforce NetworkPolicy');
  finish();
  process.exit();
}

async function create(team) {
  return api('POST', '/api/v1/sessions', {
    body: { kind: 'cdp', team, browser: 'chromium', ttl: { idleSeconds: 120, maxSeconds: 300 }, ref: 'fs-k01', wait: true, waitSeconds: 60 },
    timeout: 90000,
  });
}

await step('FS-K01 a team that allows 10.0.0.0/8 is refused while its probe reports not enforced', async () => {
  const until = Date.now() + 300000;
  let last;
  while (Date.now() < until) {
    last = await create(env.wideTeam);
    if (last.status === 503 && /egress_not_enforced/.test(last.text)) return;
    if (last.status === 201) await endSession(last.json.session.id);
    await sleep(10000);
  }
  throw new Error(`team ${env.wideTeam} was never refused, last answer ${last?.status}: ${last?.text.slice(0, 160)}`);
});

await step('FS-K01 a team with an enforced policy still gets sessions', async () => {
  const session = await createCdpSession({ team: env.team, ref: 'fs-k01-web' });
  assert(session.id, 'no session id');
  await endSession(session.id);
});

await step('FS-K01 a team without internet still gets sessions', async () => {
  const session = await createCdpSession({ team: env.lockedTeam, ref: 'fs-k01-locked' });
  assert(session.id, 'no session id');
  await endSession(session.id);
});

finish();

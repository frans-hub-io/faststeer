import { chromium } from 'playwright-core';
import { assert, createCdpSession, endSession, env, finish, kubeTry, sessionPod, step } from '../common/lib.mjs';

const rounds = Number(process.env.FASTSTEER_FIRST_NAVIGATION_ROUNDS ?? '4');

function forwarderLog(id) {
  const pod = sessionPod(id)?.metadata?.name;
  if (!pod) return 'no session pod';
  const log = kubeTry(['logs', '-n', env.sessionsNamespace, pod, '-c', 'devtools-forwarder']);
  return log.out;
}

async function firstNavigation(round) {
  const session = await createCdpSession({ ref: `e2e-first-navigation-${round}` });
  try {
    const browser = await chromium.connectOverCDP(session.urls.cdpWebSocket, { timeout: 60000 });
    try {
      const context = browser.contexts()[0] ?? (await browser.newContext());
      const page = await context.newPage();
      await page.goto(env.publicUrl, { timeout: 30000 });
      assert(/example/i.test(await page.title()), 'unexpected title');
    } finally {
      await browser.close();
    }
    return forwarderLog(session.id);
  } finally {
    await endSession(session.id);
  }
}

const logs = [];
for (let round = 1; round <= rounds; round += 1) {
  await step(`the first navigation of fresh CDP session ${round} of ${rounds} succeeds without a retry`, async () => {
    logs.push(await firstNavigation(round));
  });
}

await step('the forwarder init container of each CDP pod waited for the network to settle', async () => {
  assert(logs.length > 0, 'no session got that far');
  for (const log of logs) {
    assert(/the network settled after \d+ ms/.test(log), `unexpected log: ${log.trim().split('\n').pop()}`);
  }
});

finish();

import { chromium } from 'playwright-core';
import {
  assert, baseUrl, createCdpSession, endSession, env, finish, firstLine, report, sessionPods, skip, step, upgrade, wsBase,
} from '../../common/lib.mjs';
import { Cdp } from '../cdp.mjs';
import WebSocket from 'ws';
import { ANIMATION, Screencast } from '../../common/screencast.mjs';

const auth = { Authorization: `Bearer ${env.token}` };

async function evaluate(cdp, sessionId, expression) {
  const res = await cdp.send('Runtime.evaluate', { expression, returnByValue: true }, sessionId);
  if (res.error || res.result.exceptionDetails) {
    throw new Error(`evaluate: ${res.error?.message ?? JSON.stringify(res.result.exceptionDetails).slice(0, 120)}`);
  }
  return res.result.result.value;
}

const session = await createCdpSession({ ref: 'fs-n12' });
const cdp = await Cdp.connect(session.urls.cdpWebSocket);
const { sessionId } = await cdp.openPage();
await evaluate(cdp, sessionId, ANIMATION);

await step('FS-N12 the live view socket refuses a request without a token', async () => {
  const res = await upgrade(baseUrl, `/api/v1/sessions/${session.id}/screencast`, {});
  assert(!res.upgraded && res.status === 401, `status ${res.status}`);
});

await step('FS-N12 the live view socket refuses the session token with close 4403 after the upgrade, which grants no viewing', async () => {
  const view = await Screencast.connect(WebSocket, baseUrl, session.id, { Authorization: `Bearer ${session.token}` });
  const code = await view.closeCode();
  assert(code === 4403, `close code ${code}`);
  assert(view.frames.length === 0, 'the session token received frames');
  assert(!view.texts.some((t) => t.type === 'targets' || t.type === 'frame'), 'the session token received a page list or a frame header');
});

await step('FS-N12 a CDP session delivers JPEG frames to the owner', async () => {
  const view = await Screencast.connect(WebSocket, baseUrl, session.id, auth);
  try {
    const frame = await view.firstFrame();
    assert(frame.header?.type === 'frame', 'the binary frame did not follow a frame header');
    assert(frame.header.width > 0 && frame.header.height > 0, `frame size ${frame.header.width}x${frame.header.height}`);
    const targets = view.texts.findLast((t) => t.type === 'targets');
    assert(targets && targets.items.length > 0, 'no targets message');
  } finally {
    view.close();
  }
});

await step('FS-N12 a CDP command on the live view socket closes it with 1008 and reaches no browser', async () => {
  const before = await evaluate(cdp, sessionId, 'location.href');
  const commands = [
    { id: 1, method: 'Page.navigate', params: { url: `${env.publicUrl}/fs-n12` } },
    { id: 2, method: 'Runtime.evaluate', params: { expression: 'document.title = "fs-n12"' } },
  ];
  for (const command of commands) {
    const view = await Screencast.connect(WebSocket, baseUrl, session.id, auth);
    view.send(command);
    const code = await view.closeCode();
    assert(code === 1008, `${command.method}: close code ${code}`);
  }
  await new Promise((r) => setTimeout(r, 2000));
  const after = await evaluate(cdp, sessionId, 'location.href');
  const title = await evaluate(cdp, sessionId, 'document.title');
  assert(after === before, `the page moved from ${before} to ${after}`);
  assert(title !== 'fs-n12', 'the page title was changed through the live view socket');
});

await step('FS-N12 an oversized select message closes the socket with 1009', async () => {
  const view = await Screencast.connect(WebSocket, baseUrl, session.id, auth);
  view.send({ type: 'select', target: 'x'.repeat(2048) });
  const code = await view.closeCode();
  assert(code === 1009, `close code ${code}`);
});

await step('FS-N12 a malformed message closes the socket with 1008', async () => {
  const view = await Screencast.connect(WebSocket, baseUrl, session.id, auth);
  view.send('not json');
  const code = await view.closeCode();
  assert(code === 1008, `close code ${code}`);
});

cdp.close();
await endSession(session.id);

if (!env.liveView) {
  skip('FS-N12 a Playwright Chromium session delivers JPEG frames', 'the Playwright live view is off in this install');
} else {
  let browser;
  try {
    browser = await chromium.connect(`${wsBase}/playwright`, {
      headers: { ...auth, 'X-FastSteer-Team': env.team, 'X-FastSteer-Ref': 'fs-n12-playwright' },
      timeout: 120000,
    });
  } catch (err) {
    report(false, 'FS-N12 Playwright session opens', firstLine(err));
  }
  if (browser) {
    await step('FS-N12 a Playwright Chromium session delivers JPEG frames to the owner', async () => {
      const page = await browser.newPage();
      await page.setContent('<!doctype html><title>fs-n12</title><body></body>');
      await page.evaluate(ANIMATION);
      const pod = sessionPods('faststeer.franshub.io/kind=playwright')[0];
      assert(pod, 'no Playwright session pod');
      const id = pod.metadata.labels['faststeer.franshub.io/session-id'];
      const view = await Screencast.connect(WebSocket, baseUrl, id, auth);
      try {
        await view.firstFrame();
      } finally {
        view.close();
      }
      assert((await page.title()) === 'fs-n12', 'the Playwright page stopped answering after the live view');
    });
    await browser.close();
  }
}

finish();

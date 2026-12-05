import { chromium } from 'playwright-core';
import { assert, createCdpSession, endSession, env, finish, step, waitPodGone } from '../common/lib.mjs';

const session = await createCdpSession({ ref: 'e2e-playwright-cdp' });

async function exercise(browser, text) {
  const context = browser.contexts()[0] ?? (await browser.newContext());
  const page = await context.newPage();
  await page.setContent(`<h1 id="greeting">${text}</h1>`);
  assert((await page.textContent('#greeting')) === text, 'unexpected text');
  const png = await page.screenshot();
  assert(png.length > 500, 'the screenshot is empty');
  await page.close();
}

await step('connectOverCDP with the HTTP URL carrying the path token (URL rewriting)', async () => {
  const browser = await chromium.connectOverCDP(session.urls.cdpHttp, { timeout: 60000 });
  try {
    await exercise(browser, 'http endpoint');
  } finally {
    await browser.close();
  }
});

await step('connectOverCDP with the WebSocket URL carrying the path token', async () => {
  const browser = await chromium.connectOverCDP(session.urls.cdpWebSocket, { timeout: 60000 });
  try {
    await exercise(browser, 'socket endpoint');
  } finally {
    await browser.close();
  }
});

await step('connectOverCDP with the token in the Authorization header', async () => {
  const browser = await chromium.connectOverCDP(session.urls.cdpWebSocketHeaderAuth, {
    timeout: 60000,
    headers: { Authorization: `Bearer ${session.token}` },
  });
  try {
    await exercise(browser, 'header auth');
  } finally {
    await browser.close();
  }
});

await step('connectOverCDP navigates to a public page', async () => {
  const browser = await chromium.connectOverCDP(session.urls.cdpHttp, { timeout: 60000 });
  try {
    const context = browser.contexts()[0] ?? (await browser.newContext());
    const page = await context.newPage();
    await page.goto(env.publicUrl, { timeout: 30000 });
    assert(/example/i.test(await page.title()), 'unexpected title');
  } finally {
    await browser.close();
  }
});

await step('connectOverCDP is refused a file: URL by the broker', async () => {
  const browser = await chromium.connectOverCDP(session.urls.cdpHttp, { timeout: 60000 });
  try {
    const context = browser.contexts()[0] ?? (await browser.newContext());
    const page = await context.newPage();
    let refused = false;
    try {
      await page.goto('file:///etc/passwd', { timeout: 10000 });
    } catch {
      refused = true;
    }
    assert(refused, 'the navigation to file: succeeded');
  } finally {
    await browser.close();
  }
});

await step('the session ends on DELETE and its pod is gone', async () => {
  const status = await endSession(session.id);
  assert([202, 204].includes(status), `DELETE answered ${status}`);
  assert(await waitPodGone(session.id, 30), 'the pod is still there after 30 s');
});

finish();

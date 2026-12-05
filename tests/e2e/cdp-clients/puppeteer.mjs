import puppeteer from 'puppeteer-core';
import {
  api, assert, createCdpSession, endSession, env, finish, sleep, step, waitPodGone,
} from '../common/lib.mjs';

const session = await createCdpSession({ ref: 'e2e-puppeteer' });
const shot = (page) => page.screenshot({ type: 'png' });

await step('puppeteer connects with the token in the WebSocket path, renders and takes a screenshot', async () => {
  const browser = await puppeteer.connect({ browserWSEndpoint: session.urls.cdpWebSocket });
  try {
    const page = await browser.newPage();
    await page.setContent('<h1 id="greeting">hello from puppeteer</h1>');
    const text = await page.$eval('#greeting', (el) => el.textContent);
    assert(text === 'hello from puppeteer', `text ${text}`);
    const png = await shot(page);
    assert(png.length > 500 && png[1] === 0x50, 'the screenshot is not a PNG');
    await page.close();
  } finally {
    await browser.disconnect();
  }
});

await step('puppeteer connects through the HTTP endpoint with the token in the path (URL rewriting)', async () => {
  const browser = await puppeteer.connect({ browserURL: session.urls.cdpHttp });
  try {
    const version = await browser.version();
    assert(/chrome/i.test(version), `version ${version}`);
    const page = await browser.newPage();
    await page.setContent('<p id="x">second client</p>');
    assert((await page.$eval('#x', (el) => el.textContent)) === 'second client', 'unexpected text');
  } finally {
    await browser.disconnect();
  }
});

await step('puppeteer connects with the token in the Authorization header', async () => {
  const browser = await puppeteer.connect({
    browserWSEndpoint: session.urls.cdpWebSocketHeaderAuth,
    headers: { Authorization: `Bearer ${session.token}` },
  });
  try {
    const pages = await browser.pages();
    assert(Array.isArray(pages), 'no page list');
  } finally {
    await browser.disconnect();
  }
});

await step('puppeteer navigates to a public page', async () => {
  const browser = await puppeteer.connect({ browserWSEndpoint: session.urls.cdpWebSocket });
  try {
    const page = await browser.newPage();
    await page.goto(env.publicUrl, { timeout: 30000 });
    assert(/example/i.test(await page.title()), 'unexpected title');
  } finally {
    await browser.disconnect();
  }
});

await step('puppeteer is refused a file: URL by the broker', async () => {
  const browser = await puppeteer.connect({ browserWSEndpoint: session.urls.cdpWebSocket });
  try {
    const page = await browser.newPage();
    let refused = false;
    try {
      await page.goto('file:///etc/passwd', { timeout: 10000 });
    } catch {
      refused = true;
    }
    assert(refused, 'the navigation to file: succeeded');
  } finally {
    await browser.disconnect();
  }
});

await step('the session survives client disconnects and ends on DELETE with its pod gone', async () => {
  const view = await api('GET', `/api/v1/sessions/${session.id}`);
  assert(view.status === 200 && view.json.state !== 'ended', `state ${view.json?.state}`);
  const status = await endSession(session.id);
  assert([202, 204].includes(status), `DELETE answered ${status}`);
  await sleep(500);
  assert(await waitPodGone(session.id, 30), 'the pod is still there after 30 s');
});

finish();

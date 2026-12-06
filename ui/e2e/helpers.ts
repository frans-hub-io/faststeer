import AxeBuilder from '@axe-core/playwright';
import { expect, type Browser, type Page } from '@playwright/test';
import path from 'node:path';

export const SHOTS = path.resolve(import.meta.dirname, '..', 'screenshots');
export const SESSION_READY = 'k3vq7m2h5xw4n6p8r2t5y7z3ab';
export const SESSION_FIREFOX = 'f7ire2fox4n6p8r2t5y7z3abcd';
export const SESSION_ENDED = 'e2nd3dses4n6p8r2t5y7z3abcd';

export async function expectNoSeriousAxeViolations(page: Page, label: string): Promise<void> {
  await page.waitForFunction(() => document.getAnimations().every((a) => a.playState !== 'running'));
  const result = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
  const serious = result.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
  const summary = serious.map((v) => `${v.id} (${v.impact ?? ''}): ${v.nodes.slice(0, 3).map((n) => n.target.join(' ')).join(' | ')}`);
  expect(summary, `axe on ${label}`).toEqual([]);
}

export async function shot(page: Page, name: string): Promise<void> {
  await page.waitForFunction(() => document.getAnimations().every((a) => a.playState !== 'running'));
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({ path: path.join(SHOTS, `${name}.png`), fullPage: true });
}

export async function makeJpeg(browser: Browser, label: string): Promise<Buffer> {
  const page = await browser.newPage({ viewport: { width: 960, height: 540 } });
  await page.setContent(
    `<body style="margin:0;font:48px sans-serif;background:linear-gradient(135deg,#2b1d4a,#0e6b5c);color:#fff;display:flex;align-items:center;justify-content:center;height:100vh">${label}</body>`,
  );
  const buf = await page.screenshot({ type: 'jpeg', quality: 70 });
  await page.close();
  return buf;
}

export interface LiveMock {
  received: string[];
  opened: () => number;
}

export async function mockScreencast(page: Page, browser: Browser, mode: 'frames' | 'refuse' | 'ended' = 'frames'): Promise<LiveMock> {
  const received: string[] = [];
  let opens = 0;
  const home = await makeJpeg(browser, 'Home page');
  const checkout = await makeJpeg(browser, 'Checkout');
  await page.routeWebSocket(/\/api\/v1\/sessions\/[^/]+\/screencast$/, (ws) => {
    opens += 1;
    if (mode === 'refuse') {
      ws.send(JSON.stringify({ type: 'error', code: 'bad_request', message: 'live view not available for this session' }));
      void ws.close({ code: 4409, reason: 'not available' });
      return;
    }
    ws.onMessage((m) => {
      received.push(String(m));
      const msg = JSON.parse(String(m)) as { type: string; target: string };
      if (msg.type === 'select') {
        ws.send(JSON.stringify({ type: 'frame', target: msg.target, width: 960, height: 540, at: new Date().toISOString() }));
        ws.send(msg.target === 't2' ? checkout : home);
      }
    });
    ws.send(
      JSON.stringify({
        type: 'targets',
        items: [
          { id: 't1', url: 'https://app.example.com', title: 'Home - Example shop', type: 'page' },
          { id: 't2', url: 'https://app.example.com', title: 'Checkout - Example shop', type: 'page' },
        ],
      }),
    );
    ws.send(JSON.stringify({ type: 'frame', target: 't1', width: 960, height: 540, at: new Date().toISOString() }));
    ws.send(home);
    if (mode === 'ended') {
      setTimeout(() => ws.send(JSON.stringify({ type: 'ended', reason: 'idle_timeout' })), 300);
    }
  });
  return { received, opened: () => opens };
}

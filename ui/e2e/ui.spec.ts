import { expect, test } from './console-guard';
import { expectNoSeriousAxeViolations, mockScreencast, SESSION_ENDED, SESSION_FIREFOX, SESSION_READY, shot } from './helpers';

test('sessions list: dark by default, filters, refresh, screenshot, axe', async ({ page }) => {
  await page.goto('/');
  await expect(page).toHaveURL(/\/sessions$/);
  await expect(page.locator('html')).toHaveAttribute('data-mantine-color-scheme', 'dark');
  await expect(page.getByTestId('session-row')).toHaveCount(5);
  await shot(page, 'sessions');
  await expectNoSeriousAxeViolations(page, 'sessions');

  await page.getByTestId('filter-ended').click({ force: true });
  await expect(page.getByTestId('session-row')).toHaveCount(6);
  await page.getByTestId('filter-mine').click({ force: true });
  await expect(page).toHaveURL(/owner=me/);
  await expect(page.getByTestId('session-row').filter({ hasText: 'sam@example.com' })).toHaveCount(0);
  await shot(page, 'sessions-ended-mine');

  await page.goto('/sessions?ref=nothing-matches');
  await expect(page.getByText('No sessions with ref nothing-matches in your teams.')).toBeVisible();
  await shot(page, 'sessions-empty');
  await expectNoSeriousAxeViolations(page, 'sessions empty');
});

test('session detail: live view frames, target picker, read-only, screenshot, axe', async ({ page, browser }) => {
  const live = await mockScreencast(page, browser);
  await page.goto(`/sessions/${SESSION_READY}`);
  await expect(page.getByTestId('session-details')).toContainText('ci-4821-w3');
  await expect(page.getByTestId('live-status')).toHaveText('Live');
  await expect(page.getByTestId('live-canvas')).toHaveAttribute('data-frames', /^[1-9]/);
  await expect(page.getByTestId('event-row')).toHaveCount(3);

  await page.getByTestId('live-target').click();
  await page.getByRole('option', { name: 'Checkout - Example shop' }).click();
  await expect.poll(() => live.received.length).toBe(1);
  expect(JSON.parse(live.received[0] ?? '{}')).toEqual({ type: 'select', target: 't2' });
  await expect(page.getByTestId('live-canvas')).toHaveAttribute('data-frames', /^[2-9]/);

  await page.getByTestId('live-canvas').click({ force: true });
  await page.keyboard.type('hello');
  expect(live.received).toHaveLength(1);

  await shot(page, 'session-detail-live');
  await expectNoSeriousAxeViolations(page, 'session detail');
});

test('session detail: end button and confirmation', async ({ page, browser }) => {
  await mockScreencast(page, browser);
  await page.goto(`/sessions/${SESSION_READY}`);
  await page.getByTestId('end-session').click();
  await expect(page.getByRole('dialog')).toBeVisible();
  await shot(page, 'session-end-dialog');
  await expectNoSeriousAxeViolations(page, 'end dialog');
  await page.getByTestId('confirm-end').click();
  await expect(page.getByTestId('state-badge').first()).toHaveText('ending');
});

test('session detail: live view refused and not available', async ({ page, browser }) => {
  await mockScreencast(page, browser, 'refuse');
  await page.goto(`/sessions/${SESSION_READY}`);
  await expect(page.getByText('Live view is not available for this session')).toBeVisible();
  await shot(page, 'session-live-refused');

  await page.goto(`/sessions/${SESSION_FIREFOX}`);
  await expect(page.getByText('Live view is not available for this session')).toBeVisible();
  await expect(page.getByTestId('live-unavailable')).toContainText('Chromium');
  await shot(page, 'session-firefox');
  await expectNoSeriousAxeViolations(page, 'firefox session');
});

test('session detail: ended session and ended message from the socket', async ({ page, browser }) => {
  await page.goto(`/sessions/${SESSION_ENDED}`);
  await expect(page.getByTestId('end-info')).toContainText('idle_timeout');
  await expect(page.getByTestId('end-session')).toHaveCount(0);
  await shot(page, 'session-ended');
  await expectNoSeriousAxeViolations(page, 'ended session');

  await mockScreencast(page, browser, 'ended');
  await page.goto(`/sessions/${SESSION_READY}`);
  await expect(page.getByTestId('live-ended')).toContainText('idle_timeout');
  await shot(page, 'session-live-ended');
});

test('viewer without the watch permission', async ({ page, browser }) => {
  const live = await mockScreencast(page, browser);
  await page.goto('/sessions?mockRole=viewer');
  await expect(page.getByTestId('session-row').first()).toBeVisible();
  await page.goto('/sessions/o4th3rsess6p8r2t5y7z3abcde');
  await expect(page.getByTestId('live-unavailable')).toContainText('watch permission');
  await expect(page.getByTestId('end-session')).toHaveCount(0);
  expect(live.opened()).toBe(0);
  await page.goto('/sessions?mockRole=admin');
});

test('teams', async ({ page }) => {
  await page.goto('/teams');
  await expect(page.getByTestId('team-card')).toHaveCount(2);
  await expect(page.getByTestId('team-usage').first()).toContainText('of 20');
  await shot(page, 'teams');
  await expectNoSeriousAxeViolations(page, 'teams');
});

test('tokens: list, create shows the secret once, axe', async ({ page }) => {
  await page.goto('/tokens');
  await expect(page.getByTestId('token-row')).toHaveCount(2);
  await shot(page, 'tokens');
  await expectNoSeriousAxeViolations(page, 'tokens');
  await page.getByTestId('create-token').click();
  await page.getByLabel('Name').fill('ci-e2e');
  await page.getByPlaceholder('Pick teams').click();
  await page.getByRole('option', { name: 'web' }).click();
  await page.getByTestId('create-token-submit').click();
  await expect(page.getByTestId('token-value')).toContainText('fst_');
  await shot(page, 'tokens-created');
  await expectNoSeriousAxeViolations(page, 'token created');
  await page.getByRole('button', { name: 'I have stored it' }).click();
  await expect(page.getByTestId('token-value')).toHaveCount(0);
  await expect(page.getByTestId('token-row')).toHaveCount(3);
  await expect(page.locator('body')).not.toContainText('fst_a1b2');
});

test('about: versions, pre-pull, egress, docs in a new tab', async ({ page, context }) => {
  await page.goto('/about');
  await expect(page.getByTestId('prepull-row')).toHaveCount(3);
  await expect(page.getByTestId('about-egress')).toContainText('enforced');
  await shot(page, 'about');
  await expectNoSeriousAxeViolations(page, 'about');
  const popup = context.waitForEvent('page');
  await context.route('https://faststeer.franshub.io/**', (r) => r.fulfill({ status: 200, contentType: 'text/html', body: '<title>docs</title>' }));
  await page.getByTestId('docs-link').click();
  const tab = await popup;
  expect(tab.url()).toContain('faststeer.franshub.io');
  await tab.close();
});

test('about without settings:read, light theme choice is remembered', async ({ page }) => {
  await page.goto('/about?mockRole=viewer');
  await expect(page.getByTestId('about-egress')).toContainText('settings:read');
  await shot(page, 'about-viewer');
  await page.getByRole('button', { name: /theme|color scheme|light|dark/i }).first().click();
  await expect(page.locator('html')).toHaveAttribute('data-mantine-color-scheme', 'light');
  await shot(page, 'about-light');
  await expectNoSeriousAxeViolations(page, 'about light');
  await page.reload();
  await expect(page.locator('html')).toHaveAttribute('data-mantine-color-scheme', 'light');
  await page.goto('/about?mockRole=admin');
});

test('unknown route', async ({ page }) => {
  await page.goto('/nothing-here');
  await expect(page.getByText('Page not found')).toBeVisible();
  await shot(page, 'not-found');
});

test('mobile layout has no horizontal overflow', async ({ page, browser }) => {
  await mockScreencast(page, browser);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`/sessions/${SESSION_READY}`);
  await expect(page.getByTestId('live-status')).toHaveText('Live');
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(1);
  await shot(page, 'session-detail-mobile');
});

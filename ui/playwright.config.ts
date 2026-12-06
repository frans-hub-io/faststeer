import { defineConfig, devices } from '@playwright/test';

const port = Number(process.env.FASTSTEER_E2E_PORT ?? '5191');
const external = process.env.FASTSTEER_E2E_URL;
const chrome = process.env.FASTSTEER_E2E_CHROME;
const baseURL = external ?? `http://127.0.0.1:${String(port)}`;

export default defineConfig({
  testDir: './e2e',
  timeout: 60_000,
  expect: { timeout: 10_000 },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [['list']],
  outputDir: 'test-results',
  use: {
    baseURL,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  webServer: external
    ? undefined
    : {
        command: `npx vite --port ${String(port)} --strictPort`,
        url: baseURL,
        reuseExistingServer: false,
        timeout: 120_000,
        env: { VITE_API: 'mock' },
      },
  projects: [{ name: 'desktop', use: { ...devices['Desktop Chrome'], viewport: { width: 1400, height: 900 }, ...(chrome ? { launchOptions: { executablePath: chrome } } : {}) } }],
});

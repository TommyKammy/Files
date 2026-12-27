import { defineConfig, devices } from '@playwright/test';

const apiPort = Number(process.env.E2E_OLTP_API_PORT ?? 18791);
const webPort = Number(process.env.E2E_OLTP_WEB_PORT ?? 13001);
const webOrigin = process.env.E2E_OLTP_WEB_ORIGIN ?? `http://localhost:${webPort}`;
const apiOrigin = `http://127.0.0.1:${apiPort}`;

function childEnv(extra: Record<string, string>): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value !== undefined) env[key] = value;
  }
  return { ...env, ...extra };
}

/**
 * Isolated Enterprise OLTP E2E configuration:
 * - API: `apps/api-oltp` on 127.0.0.1:18791 backed by ephemeral PostgreSQL 18 (`FORCE RLS`) + Mock RS256 OIDC IdP
 * - Web: `apps/web` on localhost:13001 with `.next-e2e-oltp` (never collides with dev :3000 or Edge E2E :13000)
 */
export default defineConfig({
  testDir: './e2e',
  testMatch: /oltp-.*\.spec\.ts/,
  outputDir: 'test-results-oltp',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  forbidOnly: Boolean(process.env.CI),
  reporter: [
    ['list'],
    ['html', { outputFolder: 'playwright-report-oltp', open: 'never' }],
  ],
  timeout: 90_000,
  expect: {
    timeout: 15_000,
  },
  use: {
    baseURL: webOrigin,
    locale: 'ja-JP',
    timezoneId: 'Asia/Tokyo',
    viewport: { width: 1440, height: 900 },
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    video: 'retain-on-failure',
    actionTimeout: 15_000,
    navigationTimeout: 30_000,
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'], locale: 'ja-JP', timezoneId: 'Asia/Tokyo' },
    },
  ],
  webServer: [
    {
      name: 'e2e-oltp-api',
      command: 'node e2e/scripts/start-oltp-api.mjs',
      url: `${apiOrigin}/api/health`,
      timeout: 180_000,
      reuseExistingServer: false,
      gracefulShutdown: { signal: 'SIGTERM', timeout: 15_000 },
      env: childEnv({
        NODE_ENV: 'test',
        E2E_OLTP_API_PORT: String(apiPort),
        E2E_OLTP_WEB_PORT: String(webPort),
        E2E_OLTP_WEB_ORIGIN: webOrigin,
      }),
    },
    {
      name: 'e2e-oltp-web',
      command:
        process.env.E2E_OLTP_USE_PROD_BUILD === '1'
          ? `pnpm --filter @files/web exec next start --port ${webPort}`
          : `pnpm --filter @files/web exec next dev --port ${webPort}`,
      url: webOrigin,
      timeout: 180_000,
      reuseExistingServer: false,
      gracefulShutdown: { signal: 'SIGTERM', timeout: 15_000 },
      env: childEnv({
        NEXT_DIST_DIR: '.next-e2e-oltp',
        LOCAL_API_ORIGIN: apiOrigin,
        NEXT_TELEMETRY_DISABLED: '1',
        ...(process.env.E2E_OLTP_USE_PROD_BUILD === '1'
          ? { E2E_ALLOW_HTTP_ORIGIN: '1' }
          : {}),
      }),
    },
  ],
});

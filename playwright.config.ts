import { defineConfig, devices } from "@playwright/test";
import { E2E_BASE_URL, storageStatePath } from "./e2e/constants";

/**
 * End-to-end tests (Chromium) against the production build.
 *
 * Local run (disposable PostgreSQL, never your real database):
 *   docker run -d --name tocsin-e2e-pg -e POSTGRES_PASSWORD=e2e -p 127.0.0.1:55432:5432 postgres:17-alpine
 *   npm run build
 *   E2E_DATABASE_URL=postgres://postgres:e2e@127.0.0.1:55432/postgres npm run test:e2e
 *
 * `webServer` runs e2e/start-stack.ts: OSV mock, migrations + seed, worker (SYNC_DISABLED=true,
 * no network) and `next start` on port 3100. Set E2E_BASE_URL to test an already running stack.
 * The specs share one database and run serially; they can be re-run on the same database.
 */
const isCi = Boolean(process.env.CI);

export default defineConfig({
  testDir: "e2e",
  globalSetup: "./e2e/global-setup.ts",
  outputDir: "test-results",
  fullyParallel: false,
  workers: 1,
  forbidOnly: isCi,
  retries: isCi ? 1 : 0,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: isCi ? [["list"], ["html", { open: "never" }], ["github"]] : [["list"], ["html", { open: "never" }]],
  use: {
    baseURL: E2E_BASE_URL,
    locale: "fr-FR",
    timezoneId: "Europe/Paris",
    trace: "on-first-retry",
    screenshot: "only-on-failure",
  },
  projects: [
    { name: "setup", testMatch: /auth\.setup\.ts/ },
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"], storageState: storageStatePath("admin") },
      dependencies: ["setup"],
      testIgnore: /auth\.setup\.ts/,
    },
  ],
  webServer: process.env.E2E_BASE_URL
    ? undefined
    : {
        command: "node node_modules/tsx/dist/cli.mjs e2e/start-stack.ts",
        url: `${E2E_BASE_URL}/api/health`,
        reuseExistingServer: !isCi,
        timeout: 180_000,
        stdout: "pipe",
        stderr: "pipe",
        gracefulShutdown: { signal: "SIGTERM", timeout: 10_000 },
      },
});

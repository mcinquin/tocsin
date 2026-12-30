import path from "node:path";
import { defineConfig } from "vitest/config";

/**
 * Integration tests against real services (OpenLDAP, Mailpit) from docker-compose.test.yml.
 * Run with `npm run test:integration` after `npm run test:integration:up`.
 */
export default defineConfig({
  test: {
    environment: "node",
    include: ["src/**/*.integration.test.ts", "test/**/*.integration.test.ts"],
    globalSetup: ["./test/integration/global-setup.ts"],
    // The suites share one directory and one Mailpit inbox (and some tests modify them): run files serially.
    fileParallelism: false,
    testTimeout: 30_000,
    hookTimeout: 60_000,
  },
  resolve: {
    alias: {
      "@": path.resolve(import.meta.dirname, "./src"),
      "server-only": path.resolve(import.meta.dirname, "./src/lib/test/server-only-stub.ts"),
    },
  },
});

import path from "node:path";
import { configDefaults, defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    include: ["src/**/*.test.ts", "scripts/**/*.test.ts"],
    // Real-service tests run separately: `npm run test:integration` (vitest.integration.config.mts).
    exclude: [...configDefaults.exclude, "**/*.integration.test.ts"],
    testTimeout: 15_000,
    coverage: {
      provider: "v8",
      // Logic only: pages and components are covered by the Playwright suite.
      include: ["src/lib/**/*.ts", "src/worker/**/*.ts", "scripts/**/*.ts"],
      exclude: ["**/*.test.ts", "**/__fixtures__/**", "src/lib/test/**"],
      reporter: ["text-summary", "html", "lcov"],
      // Just under the current level: a change may not lower coverage. Raise them as tests grow.
      thresholds: { statements: 83, branches: 72, functions: 82, lines: 85 },
    },
  },
  resolve: {
    alias: {
      "@": path.resolve(import.meta.dirname, "./src"),
      "server-only": path.resolve(import.meta.dirname, "./src/lib/test/server-only-stub.ts"),
    },
  },
});

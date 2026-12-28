#!/usr/bin/env node
/**
 * Bundle the background worker and the migration runner into dist/, dependencies included: the
 * Docker image ships these two files without a node_modules folder of their own.
 */
import { build } from "esbuild";

await build({
  entryPoints: { worker: "src/worker/index.ts", migrate: "scripts/migrate.ts" },
  outdir: "dist",
  outExtension: { ".js": ".mjs" },
  bundle: true,
  platform: "node",
  target: "node26",
  format: "esm",
  // CommonJS dependencies (pg, pino, …) call require(), which ESM output lacks: provide one.
  banner: { js: 'import { createRequire } from "node:module"; const require = createRequire(import.meta.url);' },
  tsconfig: "tsconfig.json",
  logLevel: "info",
});

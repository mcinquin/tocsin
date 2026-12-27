#!/usr/bin/env node
/** Bundle the background worker and the migration runner into dist/. */
import { build } from "esbuild";

await build({
  entryPoints: { worker: "src/worker/index.ts", migrate: "scripts/migrate.ts" },
  outdir: "dist",
  outExtension: { ".js": ".mjs" },
  bundle: true,
  platform: "node",
  target: "node26",
  format: "esm",
  packages: "external",
  sourcemap: true,
  tsconfig: "tsconfig.json",
  logLevel: "info",
});

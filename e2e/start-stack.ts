/**
 * Starts the production build of tocsin for the e2e suite (used as Playwright `webServer`):
 *   1. migrations + seed (skipped with E2E_SKIP_SEED=1, e.g. when CI ran them as separate steps);
 *   2. the worker (`dist/worker.mjs`) with SYNC_DISABLED=true, waiting until its queues exist;
 *   3. the web app (`next start`).
 * Child output goes to e2e/.tmp/{worker,web}.log. Requires `npm run build` beforehand.
 */
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { createWriteStream, existsSync, mkdirSync } from "node:fs";
import path from "node:path";
import { E2E_BASE_URL, E2E_PORT, e2eDatabaseUrl } from "./constants";

const root = path.resolve(import.meta.dirname, "..");
const logDir = path.join(root, "e2e/.tmp");
mkdirSync(logDir, { recursive: true });

for (const file of [".next/BUILD_ID", "dist/worker.mjs"]) {
  if (!existsSync(path.join(root, file))) {
    console.error(`[e2e] ${file} is missing: run \`npm run build\` first.`);
    process.exit(1);
  }
}

/**
 * Environment of the app processes. Integrations read from a local `.env` by `next start` are
 * blanked (an empty value counts as unset) so the suite behaves the same on every machine.
 */
const env: NodeJS.ProcessEnv = {
  ...process.env,
  NODE_ENV: "production",
  NEXT_TELEMETRY_DISABLED: "1",
  DATABASE_URL: e2eDatabaseUrl(),
  BETTER_AUTH_URL: E2E_BASE_URL,
  BETTER_AUTH_SECRET: process.env.E2E_AUTH_SECRET ?? "e2e-only-secret-not-for-production-0123456789",
  SYNC_DISABLED: "true",
  LOG_LEVEL: process.env.E2E_LOG_LEVEL ?? "info",
  ADMIN_EMAIL: "",
  ADMIN_PASSWORD: "",
  LDAP_URL: "",
  SMTP_HOST: "",
  NVD_API_KEY: "",
  GITHUB_TOKEN: "",
};

const children: ChildProcess[] = [];
const shutdown = (code: number) => {
  for (const child of children) if (child.exitCode === null) child.kill("SIGTERM");
  process.exit(code);
};
process.once("SIGTERM", () => shutdown(0));
process.once("SIGINT", () => shutdown(0));

function run(label: string, args: string[]): void {
  const result = spawnSync(process.execPath, args, { cwd: root, env, stdio: "inherit" });
  if (result.status !== 0) {
    console.error(`[e2e] ${label} failed`);
    shutdown(1);
  }
}

/** Starts a long-running child; resolves when `ready` appears in its output (or immediately). */
function start(label: string, args: string[], ready?: string): Promise<ChildProcess> {
  const log = createWriteStream(path.join(logDir, `${label}.log`), { flags: "w" });
  const child = spawn(process.execPath, args, { cwd: root, env, stdio: ["ignore", "pipe", "pipe"] });
  children.push(child);
  child.stdout.pipe(log);
  child.stderr.pipe(log);
  child.once("exit", (code) => {
    console.error(`[e2e] ${label} exited with code ${code} (see e2e/.tmp/${label}.log)`);
    shutdown(1);
  });
  if (!ready) return Promise.resolve(child);
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`[e2e] ${label} not ready after 60 s`)), 60_000);
    child.stdout.on("data", (chunk: Buffer) => {
      if (!chunk.toString("utf8").includes(ready)) return;
      clearTimeout(timer);
      resolve(child);
    });
  });
}

if (process.env.E2E_SKIP_SEED !== "1") {
  const tsx = path.join(root, "node_modules/tsx/dist/cli.mjs");
  run("migrations", [path.join(root, "dist/migrate.mjs")]);
  run("seed", [tsx, path.join(root, "e2e/seed.ts")]);
}

await start("worker", [path.join(root, "dist/worker.mjs")], "tocsin worker started");
console.log("[e2e] worker ready");
await start("web", [path.join(root, "node_modules/next/dist/bin/next"), "start", "-p", String(E2E_PORT)]);
console.log(`[e2e] web starting on ${E2E_BASE_URL}`);

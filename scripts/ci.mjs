#!/usr/bin/env node
/** Local quality gate. Network npm audit only with --with-audit (ci:full). */
import { spawnSync } from "node:child_process";
import { existsSync, rmSync } from "node:fs";

const includeAudit = process.argv.includes("--with-audit");

// Stale generated Next route types make `tsc` fail after route changes.
if (existsSync(".next")) rmSync(".next", { recursive: true, force: true });

const steps = [
  { name: "Node.js", command: "node", args: ["scripts/check-node.mjs"] },
  { name: "Prettier", command: "npm", args: ["run", "format:check"] },
  { name: "ESLint", command: "npm", args: ["run", "lint"] },
  { name: "Markdownlint", command: "npm", args: ["run", "lint:md"] },
  { name: "TypeScript", command: "npm", args: ["run", "typecheck"] },
  { name: "Knip (unused code)", command: "npm", args: ["run", "knip"] },
  { name: "Vitest + coverage", command: "npm", args: ["run", "test:coverage"] },
];
if (includeAudit) steps.push({ name: "npm audit (high+)", command: "npm", args: ["run", "audit:ci"] });

for (const { name, command, args } of steps) {
  console.log(`\n▶ ${name}`);
  const result = spawnSync(command, args, { stdio: "inherit", env: process.env });
  if (result.error || result.status !== 0) {
    console.error(`✖ ${name} failed`);
    process.exit(1);
  }
}
console.log("\n✔ All CI checks passed");

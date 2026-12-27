/**
 * Create the first global admin from ADMIN_EMAIL / ADMIN_PASSWORD (no-op when an admin exists).
 * Usage: npx tsx --env-file-if-exists=.env scripts/create-admin.ts
 */
import { getDb, getPool } from "@/lib/db/client";
import { getEnv } from "@/lib/env";
import { ensureBootstrapAdmin } from "@/lib/auth/bootstrap";

try {
  const result = await ensureBootstrapAdmin(getDb(), getEnv());
  if (result.status === "created") {
    console.log(`Admin created: ${result.email}`);
  } else {
    const reasons = {
      admin_exists: "an admin already exists",
      not_configured: "ADMIN_EMAIL and ADMIN_PASSWORD are not set",
      email_taken: "a non-admin user already uses ADMIN_EMAIL",
    } as const;
    console.log(`Nothing to do: ${reasons[result.reason]}`);
  }
} catch (error) {
  console.error("Failed to create the admin:", error instanceof Error ? error.message : error);
  process.exitCode = 1;
} finally {
  await getPool().end();
}

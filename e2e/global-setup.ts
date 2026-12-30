import { Pool } from "pg";

/**
 * Runs once before the suite: forgets Better Auth rate-limit counters (5 sign-ins per minute and
 * per IP) so back-to-back local runs, which all sign in from 127.0.0.1, do not get HTTP 429.
 * Skipped when no e2e database is configured (external stack through E2E_BASE_URL).
 */
export default async function globalSetup(): Promise<void> {
  const connectionString = process.env.E2E_DATABASE_URL;
  if (!connectionString) return;
  const pool = new Pool({ connectionString, max: 1 });
  try {
    await pool.query("delete from rate_limit");
  } finally {
    await pool.end();
  }
}

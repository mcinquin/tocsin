import path from "node:path";
import { PGlite } from "@electric-sql/pglite";
import { pg_trgm } from "@electric-sql/pglite/contrib/pg_trgm";
import { drizzle } from "drizzle-orm/pglite";
import { migrate } from "drizzle-orm/pglite/migrator";
import * as schema from "@/lib/db/schema";
import type { Database } from "@/lib/db/client";

/**
 * In-process PostgreSQL (PGlite) with all migrations applied.
 * Used by DB-backed unit tests so they run without Docker.
 */
export async function createTestDb(): Promise<{ db: Database; client: PGlite; close: () => Promise<void> }> {
  const client = new PGlite({ extensions: { pg_trgm } });
  const db = drizzle(client, { schema });
  await migrate(db, { migrationsFolder: path.resolve(import.meta.dirname, "../../../drizzle") });
  return {
    // PGlite and node-postgres drizzle databases share the query-builder API used by the app.
    db: db as unknown as Database,
    client,
    close: () => client.close(),
  };
}

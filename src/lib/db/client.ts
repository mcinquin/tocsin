import { drizzle, type NodePgDatabase } from "drizzle-orm/node-postgres";
import { Pool } from "pg";
import { getEnv } from "@/lib/env";
import * as schema from "./schema";

export type Database = NodePgDatabase<typeof schema>;

const globalForDb = globalThis as unknown as { tocsinPool?: Pool; tocsinDb?: Database };

/** Shared pg pool (one per process, survives Next dev hot reloads). */
export function getPool(): Pool {
  if (!globalForDb.tocsinPool) {
    globalForDb.tocsinPool = new Pool({ connectionString: getEnv().DATABASE_URL, max: 10 });
  }
  return globalForDb.tocsinPool;
}

/** Drizzle instance bound to the shared pool. */
export function getDb(): Database {
  if (!globalForDb.tocsinDb) {
    globalForDb.tocsinDb = drizzle(getPool(), { schema, casing: "snake_case" });
  }
  return globalForDb.tocsinDb;
}

export { schema };

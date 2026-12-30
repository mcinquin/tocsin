/** Apply pending Drizzle migrations (dev: `npm run db:migrate`; Docker: dist/migrate.mjs). */
import path from "node:path";
import { drizzle } from "drizzle-orm/node-postgres";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import { Pool } from "pg";

const url = process.env.DATABASE_URL ?? "postgres://tocsin:tocsin@localhost:5432/tocsin";
const pool = new Pool({ connectionString: url, max: 1 });

try {
  await migrate(drizzle(pool), { migrationsFolder: path.resolve(process.env.MIGRATIONS_DIR ?? "drizzle") });
  console.log("Migrations applied");
} finally {
  await pool.end();
}

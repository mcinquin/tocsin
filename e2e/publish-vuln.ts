/**
 * Publishes `LATE_LODASH_RECORD` as a source sync would: ingestion, merge, then a `match.vulns`
 * job for the worker (which creates the `new_match` notifications). Run by the projects spec.
 *
 * Usage: E2E_DATABASE_URL=postgres://… tsx e2e/publish-vuln.ts
 */
import { PgBoss } from "pg-boss";
import { e2eDatabaseUrl } from "./constants";
import { LATE_LODASH_RECORD } from "./fixtures/vulns";

// Must be set before the app modules read the environment.
process.env.DATABASE_URL = e2eDatabaseUrl();

const { getDb, getPool } = await import("@/lib/db/client");
const { ingestRecords } = await import("@/lib/vuln/ingest");
const { mergeVulnerabilities } = await import("@/lib/vuln/merge");
const { QUEUES } = await import("@/worker/jobs/types");

const boss = new PgBoss({
  connectionString: e2eDatabaseUrl(),
  schema: "pgboss",
  supervise: false,
  schedule: false,
  migrate: false,
});
try {
  const db = getDb();
  const { touched } = await ingestRecords(db, [LATE_LODASH_RECORD]);
  const { priorityChanged } = await mergeVulnerabilities(db, touched);
  await boss.start();
  await boss.send(QUEUES.matchVulns, { ids: touched, priorityChanged });
  console.log(`published: ${touched.join(", ")}`);
} finally {
  await boss.stop({ graceful: false });
  await getPool().end();
}

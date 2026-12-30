/**
 * Deterministic seed of the end-to-end database: two local accounts and a small catalogue of
 * vulnerabilities ingested through the real pipeline (`ingestRecords` + `mergeVulnerabilities`).
 *
 * Usage (after `npm run db:migrate` on the same database):
 *   E2E_DATABASE_URL=postgres://… npm run e2e:seed
 *
 * Idempotent: accounts are created only when missing, records are upserted.
 */
import { E2E_USERS, e2eDatabaseUrl } from "./constants";
import { FIXTURE_RECORDS, KEV_FIXTURES, EPSS_FIXTURES, OSV_COVERED_ECOSYSTEMS } from "./fixtures/vulns";

// Must be set before the app modules read the environment.
process.env.DATABASE_URL = e2eDatabaseUrl();

const { hashPassword } = await import("better-auth/crypto");
const { sql } = await import("drizzle-orm");
const { toPgTextArray } = await import("@/lib/db/pg-array");
const { PACKAGE_ECOSYSTEMS } = await import("@/lib/queries/labels");
const { getDb, getPool } = await import("@/lib/db/client");
const { epssScores, kevEntries, syncState } = await import("@/lib/db/schema");
const { findUserIdByEmail, insertUserWithPersonalTeam } = await import("@/lib/auth/provisioning");
const { osvCursorKey, osvFolderOf } = await import("@/lib/sync/osv-coverage");
const { ingestRecords } = await import("@/lib/vuln/ingest");
const { mergeVulnerabilities } = await import("@/lib/vuln/merge");

const db = getDb();

async function seedUsers(): Promise<void> {
  for (const [role, u] of Object.entries(E2E_USERS)) {
    if (await findUserIdByEmail(db, u.email)) continue;
    const passwordHash = await hashPassword(u.password);
    await db.transaction((tx) =>
      insertUserWithPersonalTeam(tx, {
        email: u.email,
        name: u.name,
        role: role === "admin" ? "admin" : "user",
        emailVerified: true,
        account: { providerId: "credential", passwordHash },
      }),
    );
    console.log(`user created: ${u.email} (${role})`);
  }
}

async function seedCatalogue(): Promise<void> {
  for (const kev of KEV_FIXTURES) {
    await db.insert(kevEntries).values(kev).onConflictDoUpdate({ target: kevEntries.cveId, set: kev });
  }
  for (const epss of EPSS_FIXTURES) {
    await db.insert(epssScores).values(epss).onConflictDoUpdate({ target: epssScores.cveId, set: epss });
  }
  const { touched } = await ingestRecords(db, FIXTURE_RECORDS);
  await mergeVulnerabilities(db, touched);

  // Same queries as the `dictionary.refresh` job: autocomplete of package and product names.
  await db.transaction(async (tx) => {
    await tx.execute(sql`delete from package_dictionary`);
    await tx.execute(sql`
      insert into package_dictionary (ecosystem, name, vuln_count)
      select ecosystem, name, count(distinct vuln_id) from affected_packages
      where ecosystem = any(${toPgTextArray(PACKAGE_ECOSYSTEMS)}::text[])
      group by ecosystem, name`);
    await tx.execute(sql`delete from product_dictionary`);
    await tx.execute(sql`
      insert into product_dictionary (vendor, product, vuln_count)
      select vendor, product, count(distinct vuln_id) from affected_products group by vendor, product`);
  });

  // Mark the distro releases as covered by the OSV sync so adding a Debian release does not
  // enqueue a (network) `osv.sync`.
  const byFolder = Map.groupBy(OSV_COVERED_ECOSYSTEMS, osvFolderOf);
  for (const [folder, ecosystems] of byFolder) {
    const values = {
      source: osvCursorKey(folder),
      cursor: JSON.stringify({ modified: new Date().toISOString(), ecosystems }),
      status: "ok" as const,
      lastSuccessAt: new Date(),
    };
    await db.insert(syncState).values(values).onConflictDoUpdate({ target: syncState.source, set: values });
  }
  console.log(`catalogue seeded: ${touched.length} vulnerabilities`);
}

try {
  await seedUsers();
  await seedCatalogue();
} finally {
  await getPool().end();
}

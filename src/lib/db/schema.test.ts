import { sql } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createTestDb } from "@/lib/test/pglite";
import { vulnerabilities } from "./schema";

describe("database schema", () => {
  let ctx: Awaited<ReturnType<typeof createTestDb>>;
  beforeAll(async () => {
    ctx = await createTestDb();
  }, 60_000);
  afterAll(async () => ctx?.close());

  it("applies migrations and fills the generated search column", async () => {
    await ctx.db.insert(vulnerabilities).values({ id: "CVE-2024-0001", title: "Prototype pollution in lodash" });
    const rows = await ctx.db.execute<{ id: string }>(
      sql`select id from vulnerabilities where search @@ plainto_tsquery('english', 'lodash')`,
    );
    expect(rows.rows.map((r) => r.id)).toEqual(["CVE-2024-0001"]);
  });
});

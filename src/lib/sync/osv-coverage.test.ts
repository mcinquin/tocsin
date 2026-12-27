import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { syncState } from "@/lib/db/schema";
import { createTestDb } from "@/lib/test/pglite";
import { isOsvEcosystemCovered, osvFolderOf } from "./osv-coverage";

describe("isOsvEcosystemCovered (PGlite)", () => {
  let t: Awaited<ReturnType<typeof createTestDb>>;
  beforeAll(async () => {
    t = await createTestDb();
  }, 60_000);
  afterAll(async () => t?.close());

  it("is covered only when the folder cursor lists the ecosystem", async () => {
    expect(osvFolderOf("Ubuntu:22.04:LTS")).toBe("Ubuntu");
    expect(await isOsvEcosystemCovered(t.db, "Debian:12")).toBe(false);
    await t.db.insert(syncState).values({
      source: "osv:Debian",
      cursor: JSON.stringify({ modified: "2026-01-01T00:00:00.000000000Z", ecosystems: ["Debian:12"] }),
    });
    expect(await isOsvEcosystemCovered(t.db, "Debian:12")).toBe(true);
    expect(await isOsvEcosystemCovered(t.db, "Debian:13")).toBe(false);
    await t.db.insert(syncState).values({ source: "osv:Alpine", cursor: "not json" });
    expect(await isOsvEcosystemCovered(t.db, "Alpine:v3.21")).toBe(false);
  });
});

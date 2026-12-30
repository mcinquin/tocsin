import { eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { components, syncState } from "@/lib/db/schema";
import { createComponent, createProject, createTeam } from "@/lib/matching/testing";
import { createTestDb } from "@/lib/test/pglite";
import { enqueueNeverSyncedSources, enqueueUnmatchedComponents } from "./bootstrap";
import type { JobContext } from "./types";

describe("enqueueNeverSyncedSources (PGlite)", () => {
  let t: Awaited<ReturnType<typeof createTestDb>>;
  beforeAll(async () => {
    t = await createTestDb();
  }, 60_000);
  afterAll(async () => t?.close());

  it("enqueues every source on a fresh install, then only those that never succeeded", async () => {
    const send = vi.fn<JobContext["send"]>(async () => undefined);
    expect(await enqueueNeverSyncedSources(t.db, send)).toEqual([
      "kev.refresh",
      "epss.daily",
      "nvd.incremental",
      "ghsa.incremental",
      "cve5.incremental",
      "osv.sync",
      "nvd.sources",
    ]);

    await t.db.insert(syncState).values([
      { source: "kev", lastSuccessAt: new Date() },
      { source: "nvd", lastSuccessAt: new Date() },
      { source: "ghsa", status: "error" },
    ]);
    send.mockClear();
    expect(await enqueueNeverSyncedSources(t.db, send)).toEqual([
      "epss.daily",
      "ghsa.incremental",
      "cve5.incremental",
      "osv.sync",
      "nvd.sources",
    ]);
    expect(send).toHaveBeenCalledTimes(5);
  });
});

describe("enqueueUnmatchedComponents (PGlite)", () => {
  let t: Awaited<ReturnType<typeof createTestDb>>;
  beforeAll(async () => {
    t = await createTestDb();
  }, 60_000);
  afterAll(async () => t?.close());

  it("enqueues the components never matched, and nothing once they all are", async () => {
    const projectId = await createProject(t.db, await createTeam(t.db));
    const pending = await createComponent(t.db, projectId, { kind: "os", ecosystem: "Debian:12" });
    const matched = await createComponent(t.db, projectId, { kind: "package", ecosystem: "npm", name: "lodash" });
    await t.db.update(components).set({ lastMatchedAt: new Date() }).where(eq(components.id, matched));

    const send = vi.fn<JobContext["send"]>(async () => undefined);
    expect(await enqueueUnmatchedComponents(t.db, send)).toBe(1);
    expect(send).toHaveBeenCalledWith("match.components", { componentIds: [pending] });

    await t.db.update(components).set({ lastMatchedAt: new Date() });
    send.mockClear();
    expect(await enqueueUnmatchedComponents(t.db, send)).toBe(0);
    expect(send).not.toHaveBeenCalled();
  });
});

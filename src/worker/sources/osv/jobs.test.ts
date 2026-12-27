import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { and, eq } from "drizzle-orm";
import pino from "pino";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { affectedPackages, components, organization, projects, syncState } from "@/lib/db/schema";
import { getEnv } from "@/lib/env";
import { createTestDb } from "@/lib/test/pglite";
import type { JobContext } from "@/worker/jobs/types";
import { makeZip } from "@/lib/test/make-zip";
import alpine from "./__fixtures__/alpine.json";
import debian from "./__fixtures__/debian-dsa.json";
import bind9 from "./__fixtures__/debian-dsa-multi.json";
import { OSV_BUCKET, osvSyncJob, trackedEcosystems } from "./jobs";

const debian11Only = {
  id: "DLA-4000-1",
  modified: "2026-12-01T00:00:00Z",
  upstream: ["CVE-2026-4000"],
  affected: [
    {
      package: { name: "bash", ecosystem: "Debian:11" },
      ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "5.1-2+deb11u2" }] }],
    },
  ],
};
const updatedDsa = {
  ...debian,
  modified: "2026-12-22T08:00:00.123Z",
  affected: debian.affected.filter((a) => a.package.name !== "xwayland"),
};

describe("osv.sync (PGlite end to end)", () => {
  let test: Awaited<ReturnType<typeof createTestDb>>;
  let ctx: JobContext;
  let tmp: string;
  let projectId: string;
  let modifiedCsv = "";
  const previousTmp = process.env.TMPDIR;
  const requested: string[] = [];

  beforeAll(async () => {
    test = await createTestDb();
    tmp = await mkdtemp(path.join(os.tmpdir(), "tocsin-osv-test-"));
    process.env.TMPDIR = tmp;
    ctx = {
      db: test.db,
      env: getEnv(),
      log: pino({ level: "silent" }),
      send: vi.fn(async () => undefined),
    };
    await test.db.insert(organization).values({ id: "org1", name: "Org", slug: "org", createdAt: new Date() });
    const [project] = await test.db
      .insert(projects)
      .values({ organizationId: "org1", name: "infra" })
      .returning({ id: projects.id });
    projectId = project?.id ?? "";
    await test.db.insert(components).values([
      { projectId, kind: "os", ecosystem: "Debian:12" },
      { projectId, kind: "package", ecosystem: "npm", name: "lodash" },
    ]);

    const allZip = makeZip({
      "DSA-5800-1.json": JSON.stringify(debian),
      "DLA-4000-1.json": JSON.stringify(debian11Only),
      "DSA-5621-1.json": JSON.stringify(bind9),
      "broken.json": "{oops",
    });
    vi.stubGlobal("fetch", async (input: string | URL) => {
      const url = String(input);
      requested.push(url);
      if (url === `${OSV_BUCKET}/ecosystems.txt`) return new Response("Alpine\nDebian\nUbuntu\n");
      if (url === `${OSV_BUCKET}/Debian/modified_id.csv`) return new Response(modifiedCsv);
      if (url === `${OSV_BUCKET}/Debian/all.zip`) return new Response(new Uint8Array(allZip));
      if (url === `${OSV_BUCKET}/Debian/DSA-5800-1.json`) return Response.json(updatedDsa);
      if (url === `${OSV_BUCKET}/Alpine/ALPINE-CVE-2026-119586.json`) return Response.json(alpine);
      return new Response("not found", { status: 404 });
    });
  }, 60_000);

  afterAll(async () => {
    vi.unstubAllGlobals();
    process.env.TMPDIR = previousTmp;
    await rm(tmp, { recursive: true, force: true });
    await test?.close();
  });

  const cursor = async () =>
    JSON.parse(
      (await test.db.select().from(syncState).where(eq(syncState.source, "osv:Debian")))[0]?.cursor ?? "null",
    ) as unknown;
  const packagesOf = (sourceId: string) =>
    test.db
      .select({ ecosystem: affectedPackages.ecosystem, name: affectedPackages.name })
      .from(affectedPackages)
      .where(and(eq(affectedPackages.source, "osv"), eq(affectedPackages.sourceId, sourceId)));

  it("groups tracked OS releases by bucket folder", async () => {
    expect(await trackedEcosystems(test.db)).toEqual(new Map([["Debian", new Set(["Debian:12"])]]));
  });

  it("first run streams all.zip and keeps only tracked releases", async () => {
    modifiedCsv = "2026-12-20T00:00:00.5Z,DSA-5800-1\n2026-12-01T00:00:00Z,DLA-4000-1\n";
    await osvSyncJob.handler({}, ctx);

    expect(requested).toContain(`${OSV_BUCKET}/Debian/all.zip`);
    expect((await packagesOf("DSA-5800-1")).map((p) => `${p.ecosystem}/${p.name}`).sort()).toEqual([
      "Debian:12/xorg-server",
      "Debian:12/xwayland",
    ]);
    expect(await packagesOf("DLA-4000-1")).toEqual([]);
    expect(await cursor()).toEqual({ modified: "2026-12-20T00:00:00.500000000Z", ecosystems: ["Debian:12"] });
    expect(ctx.send).toHaveBeenCalledWith("vuln.merge", {
      ids: expect.arrayContaining(["CVE-2024-9632", "CVE-2023-4408", "CVE-2023-5517"]),
    });
    // Multi-CVE advisory: one share per CVE, each with the affected package.
    expect(await packagesOf("DSA-5621-1")).toEqual([]);
    expect(await packagesOf("DSA-5621-1#CVE-2023-5517")).toEqual([{ ecosystem: "Debian:12", name: "bind9" }]);
    expect(await packagesOf("DSA-5621-1#CVE-2023-4408")).toEqual([{ ecosystem: "Debian:12", name: "bind9" }]);
  });

  it("next runs fetch only the ids modified since the cursor", async () => {
    requested.length = 0;
    modifiedCsv =
      "2026-12-22T08:00:00.123Z,DSA-5800-1\n2026-12-20T00:00:00.5Z,DSA-5800-1\n2026-12-01T00:00:00Z,DLA-4000-1\n";
    await osvSyncJob.handler({}, ctx);

    expect(requested).not.toContain(`${OSV_BUCKET}/Debian/all.zip`);
    expect(requested).toContain(`${OSV_BUCKET}/Debian/DSA-5800-1.json`);
    expect((await packagesOf("DSA-5800-1")).map((p) => p.name)).toEqual(["xorg-server"]);
    expect(await cursor()).toEqual({ modified: "2026-12-22T08:00:00.123000000Z", ecosystems: ["Debian:12"] });
  });

  it("a newly tracked release triggers a new full pass", async () => {
    await test.db.insert(components).values({ projectId, kind: "os", ecosystem: "Debian:11" });
    requested.length = 0;
    await osvSyncJob.handler({}, ctx);

    expect(requested).toContain(`${OSV_BUCKET}/Debian/all.zip`);
    expect(await packagesOf("DLA-4000-1")).toEqual([{ ecosystem: "Debian:11", name: "bash" }]);
    expect(await cursor()).toMatchObject({ ecosystems: ["Debian:11", "Debian:12"] });
  });
});

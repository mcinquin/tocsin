import { eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { componentMatches, components, vulnerabilities } from "@/lib/db/schema";
import { createTestDb } from "@/lib/test/pglite";
import { matchComponents, matchVulnerabilities } from "./engine";
import { createComponent, createProject, createTeam, ingest, record } from "./testing";

const LODASH_GHSA = record({
  source: "ghsa",
  sourceId: "GHSA-35jh-r3h4-6jhm",
  aliases: ["CVE-2021-23337"],
  severity: "high",
  packages: [{ ecosystem: "npm", name: "lodash", vulnerableRange: "< 4.17.21", firstPatched: "4.17.21" }],
});

const LODASH_OLD = record({
  source: "ghsa",
  sourceId: "GHSA-old0-0000-0000",
  aliases: ["CVE-2018-3721"],
  packages: [{ ecosystem: "npm", name: "lodash", vulnerableRange: "< 4.6.0", firstPatched: "4.6.0" }],
});

const debian = (cve: string, ecosystem: string, name: string, fixed?: string) =>
  record({
    source: "osv",
    sourceId: `DEBIAN-${cve}-${ecosystem}-${name}`,
    aliases: [cve],
    packages: [
      {
        ecosystem,
        name,
        ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, ...(fixed ? [{ fixed }] : [])] }],
      },
    ],
  });

const nginxCve = (status: "affected" | "unaffected") =>
  record({
    source: "cve5",
    sourceId: status === "affected" ? "CVE-2024-7347" : "CVE-2024-0001",
    products: [{ matchKind: "cna", vendor: "F5", product: "NGINX Open Source", versionExact: "1.27.0", status }],
  });

describe("matching engine (PGlite)", () => {
  let ctx: Awaited<ReturnType<typeof createTestDb>>;
  let projectId: string;

  beforeAll(async () => {
    ctx = await createTestDb();
    projectId = await createProject(ctx.db, await createTeam(ctx.db));
  }, 60_000);
  afterAll(async () => ctx?.close());

  const matchesOf = async (componentId: string) =>
    (await ctx.db.select().from(componentMatches).where(eq(componentMatches.componentId, componentId))).sort((a, b) =>
      a.vulnId.localeCompare(b.vulnId),
    );

  it("a package gets every vulnerability of that package, whatever the affected versions", async () => {
    await ingest(ctx.db, [LODASH_GHSA, LODASH_OLD]);
    const lodash = await createComponent(ctx.db, projectId, { kind: "package", ecosystem: "NPM", name: "Lodash" });
    const other = await createComponent(ctx.db, projectId, { kind: "package", ecosystem: "PyPI", name: "lodash" });

    const summary = await matchComponents(ctx.db, [lodash, other]);
    expect(summary).toEqual({ upserted: 2, removed: 0, changes: [] });
    expect((await matchesOf(lodash)).map((m) => [m.vulnId, m.distroFixed])).toEqual([
      ["CVE-2018-3721", false],
      ["CVE-2021-23337", false],
    ]);
    expect(await matchesOf(other)).toEqual([]);
    const [row] = await ctx.db
      .select({ lastMatchedAt: components.lastMatchedAt })
      .from(components)
      .where(eq(components.id, lodash));
    expect(row?.lastMatchedAt).toBeInstanceOf(Date);
  });

  it("an OS release gets every advisory of the release, flagged when the distribution fixed it", async () => {
    await ingest(ctx.db, [
      debian("CVE-2024-0727", "Debian:12", "openssl", "3.0.13-1~deb12u1"),
      debian("CVE-2025-0001", "Debian:12", "glibc"),
      // Fixed in one source package, still open in another: not fixed for the release.
      debian("CVE-2025-0002", "Debian:12", "linux", "6.1.99-1"),
      debian("CVE-2025-0002", "Debian:12", "linux-signed"),
      debian("CVE-2025-0003", "Debian:13", "glibc"),
    ]);
    const bookworm = await createComponent(ctx.db, projectId, { kind: "os", ecosystem: "Debian:12" });

    await matchComponents(ctx.db, [bookworm]);
    expect((await matchesOf(bookworm)).map((m) => [m.vulnId, m.distroFixed])).toEqual([
      ["CVE-2024-0727", true],
      ["CVE-2025-0001", false],
      ["CVE-2025-0002", false],
    ]);
  });

  it("a product matches on vendor and product, unless every record says unaffected", async () => {
    await ingest(ctx.db, [nginxCve("affected"), nginxCve("unaffected")]);
    const nginx = await createComponent(ctx.db, projectId, {
      kind: "product",
      vendor: "f5",
      product: "nginx open source",
    });
    const wrongVendor = await createComponent(ctx.db, projectId, {
      kind: "product",
      vendor: "igor_sysoev",
      product: "nginx_open_source",
    });

    await matchComponents(ctx.db, [nginx, wrongVendor]);
    expect((await matchesOf(nginx)).map((m) => m.vulnId)).toEqual(["CVE-2024-7347"]);
    expect(await matchesOf(wrongVendor)).toEqual([]);
  });

  it("re-matching keeps first_matched_at and drops pairs that no longer apply", async () => {
    const project = await createProject(ctx.db, await createTeam(ctx.db));
    const lodash = await createComponent(ctx.db, project, { kind: "package", ecosystem: "npm", name: "lodash" });
    await matchComponents(ctx.db, [lodash], { now: () => new Date("2026-01-01T00:00:00Z") });
    await ctx.db.update(vulnerabilities).set({ rejected: true }).where(eq(vulnerabilities.id, "CVE-2018-3721"));

    const summary = await matchComponents(ctx.db, [lodash], { now: () => new Date("2026-02-01T00:00:00Z") });
    expect(summary).toMatchObject({ upserted: 0, removed: 1 });
    expect(await matchesOf(lodash)).toEqual([
      expect.objectContaining({ vulnId: "CVE-2021-23337", firstMatchedAt: new Date("2026-01-01T00:00:00Z") }),
    ]);
    await ctx.db.update(vulnerabilities).set({ rejected: false }).where(eq(vulnerabilities.id, "CVE-2018-3721"));
  });

  it("vulnerability re-matches report new pairs, except those already fixed by the distribution", async () => {
    const team = await createTeam(ctx.db);
    const project = await createProject(ctx.db, team);
    const lodash = await createComponent(ctx.db, project, { kind: "package", ecosystem: "npm", name: "lodash" });
    const bookworm = await createComponent(ctx.db, project, { kind: "os", ecosystem: "Debian:12" });
    await matchComponents(ctx.db, [lodash, bookworm]);

    const ids = await ingest(ctx.db, [
      record({
        source: "ghsa",
        sourceId: "GHSA-new0-0000-0000",
        aliases: ["CVE-2026-0100"],
        packages: [{ ecosystem: "npm", name: "lodash", vulnerableRange: "< 5.0.0" }],
      }),
      debian("CVE-2026-0101", "Debian:12", "curl"),
      debian("CVE-2026-0102", "Debian:12", "zlib", "1:1.2.13.dfsg-1+deb12u1"),
    ]);
    const summary = await matchVulnerabilities(ctx.db, [...ids, "CVE-2021-23337"]);
    expect(
      summary.changes.filter((c) => c.projectId === project).sort((a, b) => a.vulnId.localeCompare(b.vulnId)),
    ).toEqual([
      { componentId: lodash, projectId: project, vulnId: "CVE-2026-0100" },
      { componentId: bookworm, projectId: project, vulnId: "CVE-2026-0101" },
    ]);
    expect((await matchesOf(bookworm)).find((m) => m.vulnId === "CVE-2026-0102")?.distroFixed).toBe(true);

    // The advisory now lists the fix: the pair stays, flagged.
    await ingest(ctx.db, [debian("CVE-2026-0101", "Debian:12", "curl", "8.0.0-1")]);
    const again = await matchVulnerabilities(ctx.db, ["CVE-2026-0101"]);
    expect(again.changes).toEqual([]);
    expect((await matchesOf(bookworm)).find((m) => m.vulnId === "CVE-2026-0101")?.distroFixed).toBe(true);
  });
});

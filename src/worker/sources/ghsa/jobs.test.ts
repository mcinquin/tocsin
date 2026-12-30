import { readFileSync } from "node:fs";
import path from "node:path";
import { eq } from "drizzle-orm";
import pino from "pino";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { affectedPackages, vulnAliases, vulnerabilities, vulnSourceRecords } from "@/lib/db/schema";
import { getEnv } from "@/lib/env";
import { createTestDb } from "@/lib/test/pglite";
import { QUEUES, type JobContext } from "@/worker/jobs/types";
import { getCursor, setCursor } from "@/worker/lib/sync-state";
import { GHSA_HISTORY_KEY, ghsaJobs, runGhsaBackfill, runGhsaIncremental } from "./jobs";

const fixture = readFileSync(path.join(import.meta.dirname, "__fixtures__/advisories-page.json"), "utf8");

type Sent = { queue: string; data?: object; options?: object };

function page(body: string, next?: string) {
  const headers: Record<string, string> = { "content-type": "application/json", "x-ratelimit-remaining": "4999" };
  if (next) headers.link = `<https://api.github.com/advisories?per_page=100&after=${next}>; rel="next"`;
  return new Response(body, { status: 200, headers });
}

describe("ghsa jobs (PGlite)", () => {
  let db: Awaited<ReturnType<typeof createTestDb>>;
  let sent: Sent[];
  let ctx: JobContext;

  beforeAll(async () => {
    db = await createTestDb();
  }, 60_000);
  afterAll(async () => db?.close());
  afterEach(() => vi.unstubAllGlobals());

  const makeCtx = (): JobContext => {
    sent = [];
    return {
      db: db.db,
      env: { ...getEnv(), GITHUB_TOKEN: "test-token", SYNC_HISTORY_YEARS: 1 },
      log: pino({ level: "silent" }),
      send: async (queue, data, options) => void sent.push({ queue, data, options }),
    };
  };

  it("registers both queues", () => {
    expect(ghsaJobs.map((j) => j.queue).sort()).toEqual([QUEUES.ghsaBackfill, QUEUES.ghsaIncremental].sort());
  });

  const history = async () =>
    JSON.parse((await getCursor(db.db, GHSA_HISTORY_KEY)) ?? "null") as Record<string, string> | null;
  const NOW = new Date("2026-12-27T12:00:00.000Z");

  it("backfills a page: aliases, affected packages, CVE attachment, position and re-enqueue", async () => {
    ctx = makeCtx();
    const fetchMock = vi.fn(async (url: string) => {
      const params = new URL(url).searchParams;
      expect(params.get("sort")).toBe("published");
      expect(params.get("direction")).toBe("desc");
      if (
        params.get("type") === "reviewed" &&
        params.get("published")?.startsWith("2026-12-20") &&
        !params.get("after")
      )
        return page(fixture, "r1");
      return page("[]");
    });
    vi.stubGlobal("fetch", fetchMock);

    const first = await runGhsaBackfill(ctx, 1, NOW);
    expect(first).toMatchObject({ items: 4, pages: 1, complete: false });
    // First tier: the advisories published in the last 7 days.
    expect(new URL(fetchMock.mock.calls[0]?.[0] as string).searchParams.get("published")).toBe(
      "2026-12-20T12:00:00Z..2026-12-27T12:00:00Z",
    );
    expect(await history()).toEqual({
      anchor: NOW.toISOString(),
      coveredFrom: NOW.toISOString(),
      type: "reviewed",
      after: "r1",
    });
    expect(sent.filter((s) => s.queue === QUEUES.ghsaBackfill)).toEqual([
      { queue: QUEUES.ghsaBackfill, data: {}, options: { singletonKey: "ghsa-backfill" } },
    ]);
    const merged = sent.filter((s) => s.queue === QUEUES.vulnMerge).flatMap((s) => (s.data as { ids: string[] }).ids);
    expect(merged.sort()).toEqual(["CVE-2020-28500", "CVE-2026-159721", "GHSA-wh4w-qw73-cw25", "GHSA-wxf5-8phr-vj53"]);

    // The reviewed GHSA is attached to its CVE.
    const [alias] = await db.db.select().from(vulnAliases).where(eq(vulnAliases.alias, "GHSA-29mw-wpgm-hmr9"));
    expect(alias?.vulnId).toBe("CVE-2020-28500");
    const [cveRow] = await db.db.select().from(vulnerabilities).where(eq(vulnerabilities.id, "CVE-2020-28500"));
    expect(cveRow).toBeDefined();
    const [record] = await db.db
      .select()
      .from(vulnSourceRecords)
      .where(eq(vulnSourceRecords.sourceId, "GHSA-29mw-wpgm-hmr9"));
    expect(record).toMatchObject({ source: "ghsa", vulnId: "CVE-2020-28500" });

    const lodashPkgs = await db.db.select().from(affectedPackages).where(eq(affectedPackages.vulnId, "CVE-2020-28500"));
    expect(lodashPkgs.map((p) => `${p.ecosystem}/${p.name}`).sort()).toEqual(["RubyGems/lodash-rails", "npm/lodash"]);
    expect(lodashPkgs.find((p) => p.name === "lodash")).toMatchObject({
      vulnerableRange: ">= 4.0.0, < 4.17.21",
      firstPatched: "4.17.21",
      ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "4.0.0" }, { fixed: "4.17.21" }] }],
    });

    // Malware: PyPI names normalized by ingest (PEP 503).
    const malwarePkgs = await db.db
      .select()
      .from(affectedPackages)
      .where(eq(affectedPackages.vulnId, "GHSA-wxf5-8phr-vj53"));
    expect(malwarePkgs.map((p) => `${p.ecosystem}/${p.name}`).sort()).toEqual(["PyPI/swift-fetch", "PyPI/swiftfetch"]);

    // Second slice resumes after r1, finishes the 7-day tier, then the 30-day, 90-day and one-year
    // tiers (each type of each tier is one empty page) down to SYNC_HISTORY_YEARS=1.
    ctx = makeCtx();
    fetchMock.mockClear();
    const second = await runGhsaBackfill(ctx, 20, NOW);
    expect(second).toMatchObject({ complete: true, pages: 12 });
    const queries = fetchMock.mock.calls.map(([url]) => Object.fromEntries(new URL(url).searchParams));
    expect(queries[0]).toMatchObject({ type: "reviewed", after: "r1" });
    expect(queries.filter((q) => q.type === "reviewed").map((q) => q.published)).toEqual([
      "2026-12-20T12:00:00Z..2026-12-27T12:00:00Z",
      "2026-11-27T12:00:00Z..2026-12-20T12:00:00Z",
      "2026-09-28T12:00:00Z..2026-11-27T12:00:00Z",
      "2025-12-27T12:00:00Z..2026-09-28T12:00:00Z",
    ]);
    expect(queries.slice(1, 3).map((q) => q.type)).toEqual(["malware", "unreviewed"]);
    expect(await history()).toEqual({ anchor: NOW.toISOString(), coveredFrom: "2025-12-27T12:00:00.000Z" });
    expect(sent.filter((s) => s.queue === QUEUES.ghsaBackfill)).toEqual([]);
  });

  it("re-enqueues the backfill after the rate-limit reset, keeping its position", async () => {
    const complete = (await getCursor(db.db, GHSA_HISTORY_KEY)) ?? "";
    const inProgress = { anchor: NOW.toISOString(), coveredFrom: NOW.toISOString(), type: "unreviewed", after: "u1" };
    await setCursor(db.db, GHSA_HISTORY_KEY, JSON.stringify(inProgress));
    ctx = makeCtx();
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(JSON.stringify({ message: "API rate limit exceeded" }), { status: 403 })),
    );
    const result = await runGhsaBackfill(ctx, 5, NOW);
    expect(result.rateLimitedUntil).toBeInstanceOf(Date);
    expect(sent).toEqual([
      {
        queue: QUEUES.ghsaBackfill,
        data: {},
        options: { singletonKey: "ghsa-backfill", startAfterSeconds: expect.any(Number) },
      },
    ]);
    expect(await history()).toEqual(inProgress);
    await setCursor(db.db, GHSA_HISTORY_KEY, complete);
  });

  it("incremental: initializes on first run, then fetches every type since cursor - 1h", async () => {
    ctx = makeCtx();
    const t0 = new Date("2026-12-25T10:00:00.000Z");
    const init = await runGhsaIncremental(ctx, t0);
    expect(init.status).toBe("initialized");
    expect(await getCursor(db.db, "ghsa")).toBe(t0.toISOString());
    expect(sent.map((s) => s.queue)).toEqual([QUEUES.ghsaBackfill]);

    ctx = makeCtx();
    const fetchMock = vi.fn(async (url: string) => {
      const type = new URL(url).searchParams.get("type");
      return page(type === "malware" ? fixture : "[]");
    });
    vi.stubGlobal("fetch", fetchMock);
    const t1 = new Date("2026-12-25T11:05:00.000Z");
    const res = await runGhsaIncremental(ctx, t1);
    expect(res).toEqual({ items: 4, status: "ok" });
    expect(await getCursor(db.db, "ghsa")).toBe(t1.toISOString());
    const queries = fetchMock.mock.calls.map(([url]) => Object.fromEntries(new URL(url).searchParams));
    expect(queries.map((q) => q.type)).toEqual(["reviewed", "malware", "unreviewed"]);
    for (const q of queries)
      expect(q).toMatchObject({ modified: ">2026-12-25T09:00:00Z", sort: "updated", direction: "asc" });
    // Backfill is complete: not re-enqueued.
    expect(sent.some((s) => s.queue === QUEUES.ghsaBackfill)).toBe(false);
  });

  it("incremental: keeps the cursor when a type fails", async () => {
    await setCursor(db.db, "ghsa", "2026-12-25T11:05:00.000Z");
    ctx = makeCtx();
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) =>
        new URL(url).searchParams.get("type") === "unreviewed" ? new Response("boom", { status: 400 }) : page("[]"),
      ),
    );
    await expect(runGhsaIncremental(ctx, new Date("2026-12-25T12:05:00.000Z"))).rejects.toThrow(/HTTP 400/);
    expect(await getCursor(db.db, "ghsa")).toBe("2026-12-25T11:05:00.000Z");
  });
});

import { eq, sql } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { insertMembership, insertTeam, insertUserWithPersonalTeam } from "@/lib/auth/provisioning";
import type { Database } from "@/lib/db/client";
import {
  affectedPackages,
  affectedProducts,
  auditLog,
  componentMatches,
  notifications,
  packageDictionary,
  productDictionary,
  projects,
  syncRuns,
  syncState,
  triage,
  triageHistory,
  vulnAliases,
  vulnerabilities,
} from "@/lib/db/schema";
import { createTestDb } from "@/lib/test/pglite";
import {
  catalogueUrgent,
  getDailyPublications,
  getDashboardStats,
  getFocusItems,
  getRiskMatrix,
  getSeverityBreakdown,
  getTopCwes,
  getTopExposedComponents,
  getTopVendors,
  countUntriaged,
  getUntriagedAffected,
  parseDashboardPeriod,
  parseFocusTab,
} from "./dashboard";
import {
  csvCell,
  EXPLORER_COUNT_CAP,
  EXPLORER_MAX_PAGE,
  EXPLORER_PAGE_SIZE,
  explorerQueryString,
  exportVulnerabilities,
  parseExplorerFilters,
  searchVulnerabilities,
  toCsv,
} from "./explorer";
import { getVulnProducts } from "./vuln-products";
import { countUnread, listNotifications, markAllNotificationsRead, markNotificationsRead } from "./inbox";
import {
  componentInputSchema,
  createComponent,
  createProject,
  deleteComponent,
  deleteProject,
  getProjectForUser,
  getProjectRiskSummary,
  listMutedProjects,
  listProjectComponents,
  listProjectMatches,
  listProjectsForUser,
  listProjectVulnerabilities,
  normalizeComponentInput,
  ProjectError,
  setProjectMute,
  setTriage,
  suggestPackages,
  suggestProducts,
  updateComponent,
} from "./projects";
import { getNotificationPrefs, saveNotificationPrefs } from "./settings";
import { getNvdHistorySummary, getSyncOverview } from "./sync";
import {
  getTriageHistory,
  getUserMatchesForVulnerability,
  getVulnerabilityDetail,
  resolveVulnerabilityId,
} from "./vulns";

const NOW = new Date("2026-12-20T12:00:00Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000);

describe("queries", () => {
  let db: Database;
  let close: () => Promise<void>;
  const ids = {
    alice: "",
    bob: "",
    viewer: "",
    teamA: "",
    teamB: "",
    projectA: "",
    projectB: "",
    lodash: "",
    lodashB: "",
    debian: "",
  };

  beforeAll(async () => {
    ({ db, close } = await createTestDb());
    const mk = (email: string) =>
      insertUserWithPersonalTeam(db, {
        email,
        name: email,
        role: "user",
        account: { providerId: "credential", passwordHash: "x" },
      });
    ids.alice = (await mk("alice@example.org")).userId;
    ids.bob = (await mk("bob@example.org")).userId;
    ids.viewer = (await mk("viewer@example.org")).userId;
    ids.teamA = (await insertTeam(db, { name: "Équipe A", ownerId: ids.alice })).id;
    ids.teamB = (await insertTeam(db, { name: "Équipe B", ownerId: ids.bob })).id;
    await insertMembership(db, { organizationId: ids.teamA, userId: ids.viewer, role: "viewer", source: "manual" });

    await db.insert(vulnerabilities).values([
      {
        id: "CVE-2026-0001",
        title: "Prototype pollution in lodash",
        description: "lodash merge allows prototype pollution.",
        publishedAt: daysAgo(0.5),
        modifiedAt: daysAgo(0.5),
        severity: "critical",
        cvssScore: 9.8,
        priority: 1,
        priorityScore: 80,
        isKev: true,
        kevAddedAt: daysAgo(2).toISOString().slice(0, 10),
        kevDueAt: daysAgo(-5).toISOString().slice(0, 10),
        epssScore: 0.7,
        epssDelta7d: 0.2,
        sources: ["nvd", "ghsa"],
        vendors: ["lodash"],
        cwes: ["CWE-1321"],
      },
      {
        id: "CVE-2026-0002",
        title: "Request smuggling in nginx",
        description: "nginx HTTP/2 smuggling.",
        publishedAt: daysAgo(3),
        severity: "high",
        cvssScore: 7.5,
        priority: 3,
        sources: ["nvd"],
        vendors: ["f5", "nginx"],
        cwes: ["CWE-444"],
      },
      {
        id: "CVE-2026-0003",
        title: "Old medium issue",
        publishedAt: new Date("2026-11-10T00:00:00Z"),
        severity: "medium",
        cvssScore: 5,
        priority: 4,
        epssScore: 0.01,
        sources: ["cve5"],
        vendors: ["lodash"],
        cwes: ["CWE-1321"],
      },
      {
        id: "CVE-2026-0004",
        title: "Rejected entry",
        publishedAt: daysAgo(1),
        rejected: true,
        priority: 0,
        sources: ["nvd"],
      },
      {
        id: "MAL-2026-0005",
        kind: "malware",
        title: "Malicious package evil-pkg",
        publishedAt: daysAgo(4),
        severity: "critical",
        priority: 1,
        sources: ["osv"],
        cwes: ["CWE-506"],
      },
    ]);
    await db.insert(vulnAliases).values([
      { alias: "CVE-2026-0001", vulnId: "CVE-2026-0001" },
      { alias: "GHSA-29mw-wpgm-hmr9", vulnId: "CVE-2026-0001" },
    ]);
    await db.insert(affectedPackages).values([
      {
        vulnId: "CVE-2026-0001",
        source: "ghsa",
        sourceId: "GHSA-29mw-wpgm-hmr9",
        ecosystem: "npm",
        name: "lodash",
        vulnerableRange: "< 4.17.22",
        firstPatched: "4.17.22",
      },
      {
        vulnId: "CVE-2026-0002",
        source: "osv",
        sourceId: "DEBIAN-CVE-2026-0002",
        ecosystem: "Debian:12",
        name: "nginx",
      },
    ]);

    const [pa] = await db.insert(projects).values({ organizationId: ids.teamA, name: "API" }).returning();
    const [pb] = await db.insert(projects).values({ organizationId: ids.teamB, name: "Site" }).returning();
    ids.projectA = pa!.id;
    ids.projectB = pb!.id;

    const lodash = normalizeComponentInput(
      componentInputSchema.parse({ kind: "package", ecosystem: "npm", name: " Lodash " }),
    );
    ids.lodash = await createComponent(db, { projectId: ids.projectA, component: lodash, userId: ids.alice });
    ids.debian = await createComponent(db, {
      projectId: ids.projectA,
      component: normalizeComponentInput(componentInputSchema.parse({ kind: "os", ecosystem: "Debian:12" })),
      userId: ids.alice,
    });
    ids.lodashB = await createComponent(db, { projectId: ids.projectB, component: lodash, userId: ids.bob });

    await db.insert(componentMatches).values([
      { componentId: ids.lodash, vulnId: "CVE-2026-0001" },
      { componentId: ids.debian, vulnId: "CVE-2026-0002" },
      { componentId: ids.debian, vulnId: "CVE-2026-0003", distroFixed: true },
      { componentId: ids.lodashB, vulnId: "CVE-2026-0001" },
      { componentId: ids.lodashB, vulnId: "MAL-2026-0005" },
    ]);
  }, 60_000);
  afterAll(async () => close());

  describe("component input", () => {
    it("normalizes names with naming.ts and counts matches", async () => {
      const rows = await listProjectComponents(db, ids.projectA);
      expect(rows.find((r) => r.id === ids.lodash)).toMatchObject({
        ecosystem: "npm",
        name: "lodash",
        matchCount: 1,
        distroFixedCount: 0,
      });
      expect(rows.find((r) => r.id === ids.debian)).toMatchObject({
        kind: "os",
        ecosystem: "Debian:12",
        name: null,
        matchCount: 2,
        distroFixedCount: 1,
      });
      expect(
        normalizeComponentInput(
          componentInputSchema.parse({ kind: "product", vendor: "Apache ", product: "HTTP Server" }),
        ),
      ).toMatchObject({
        vendor: "apache",
        product: "http_server",
      });
      expect(
        normalizeComponentInput(
          componentInputSchema.parse({ kind: "package", ecosystem: "PyPI", name: "Django_Rest.Framework" }),
        ).name,
      ).toBe("django-rest-framework");
    });

    it("rejects unknown ecosystems and duplicate components", async () => {
      expect(componentInputSchema.safeParse({ kind: "package", ecosystem: "cobol", name: "x" }).success).toBe(false);
      expect(componentInputSchema.safeParse({ kind: "os", ecosystem: "Debian 12; drop" }).success).toBe(false);
      const lodash = normalizeComponentInput(
        componentInputSchema.parse({ kind: "package", ecosystem: "npm", name: "LODASH" }),
      );
      await expect(
        createComponent(db, { projectId: ids.projectA, component: lodash, userId: ids.alice }),
      ).rejects.toBeInstanceOf(ProjectError);
    });
  });

  describe("access control", () => {
    it("lists only the projects of the user's teams", async () => {
      expect((await listProjectsForUser(db, ids.alice)).map((p) => p.name)).toEqual(["API"]);
      expect((await listProjectsForUser(db, ids.bob)).map((p) => p.name)).toEqual(["Site"]);
      expect(await getProjectForUser(db, ids.bob, ids.projectA)).toBeNull();
      expect(await getProjectForUser(db, ids.viewer, ids.projectA)).toMatchObject({ role: "viewer" });
      expect(await getProjectForUser(db, ids.bob, "not-a-uuid")).toBeNull();
    });

    it("computes project counters", async () => {
      const [api] = await listProjectsForUser(db, ids.alice);
      expect(api).toMatchObject({ componentCount: 2, openCount: 2, openP1: 1 });
      expect(await getProjectRiskSummary(db, api!.id)).toEqual({ open: 2, p1: 1, p2: 0, kev: 1, untriaged: 2 });
    });

    it("shows only matches of visible projects on a vulnerability", async () => {
      const alice = await getUserMatchesForVulnerability(db, ids.alice, "CVE-2026-0001");
      expect(alice.map((m) => m.projectName)).toEqual(["API"]);
      const bob = await getUserMatchesForVulnerability(db, ids.bob, "CVE-2026-0001");
      expect(bob.map((m) => m.projectName)).toEqual(["Site"]);
    });

    it("scopes the 'mine' dashboard to the user's components", async () => {
      const alice = await getDashboardStats(db, ids.alice, "mine", NOW);
      expect(alice.openP1P2).toBe(1); // MAL-2026-0005 belongs to team B
      const bob = await getDashboardStats(db, ids.bob, "mine", NOW);
      expect(bob.openP1P2).toBe(2);
      const top = await getTopExposedComponents(db, ids.alice);
      // Lodash first (a P1); Debian 12 counts only its open match, not the one the distribution fixed.
      expect(top.map((c) => [c.componentId, c.open])).toEqual([
        [ids.lodash, 1],
        [ids.debian, 1],
      ]);
      const untriaged = await getUntriagedAffected(db, ids.bob);
      expect(untriaged.map((u) => u.vulnId).sort()).toEqual(["CVE-2026-0001", "MAL-2026-0005"]);
      expect(await countUntriaged(db, ids.bob)).toEqual({ total: 2, urgent: 2, kev: 1 }); // CVE-2026-0001 is in the KEV catalogue
    });
  });

  describe("dashboard", () => {
    it("counts publications, KEV and priorities on the whole catalogue (rejected excluded)", async () => {
      const stats = await getDashboardStats(db, ids.alice, "all", NOW);
      expect(stats).toEqual({
        last24h: 1,
        prev24h: 0, // the only publication 24–48 h ago is rejected
        monthToDate: 3,
        prevMonthToDate: 1,
        p1: 1, // MAL-2026-0005 (malicious package, P1 by design) is left out of the catalogue counter
        p2: 0,
        openP1P2: 1,
        kev30d: 1,
        kevDueSoon: 1,
        kevOverdue: 0,
        kevTotal: 1,
      });
    });

    it("counts catalogue P1/P2 through the vulns_urgent_idx partial index", async () => {
      // A tiny table always favours a sequential scan: forbid it to see whether the index applies,
      // i.e. whether the query predicate still implies the index predicate.
      const plan = await db.transaction(async (tx) => {
        await tx.execute(sql`set local enable_seqscan = off`);
        return tx.execute(sql`explain select count(*) from ${vulnerabilities} where ${catalogueUrgent}`);
      });
      expect(JSON.stringify(plan.rows)).toContain("vulns_urgent_idx");
    });

    it("builds the daily series and the focus tabs", async () => {
      const series = await getDailyPublications(db, ids.alice, "all", NOW);
      expect(series).toHaveLength(30);
      expect(series.at(-1)).toMatchObject({ day: "2026-12-20", critical: 1 });
      expect(series.reduce((sum, p) => sum + p.critical + p.high + p.medium + p.low + p.unknown, 0)).toBe(3);
      const focus = async (tab: string) =>
        (await getFocusItems(db, ids.alice, "all", parseFocusTab(tab), NOW)).map((v) => v.id);
      expect(await focus("p1")).toEqual(["CVE-2026-0001"]); // MAL-2026-0005: malicious packages left out of the catalogue tab
      expect(await focus("kev")).toEqual(["CVE-2026-0001"]);
      expect(await focus("epss")).toEqual(["CVE-2026-0001"]);
      expect(await focus("critical")).toEqual(["CVE-2026-0001", "MAL-2026-0005"]);
      expect(await focus("nonsense")).toEqual(await focus("p1"));
      const [card] = await getFocusItems(db, ids.alice, "all", "kev", NOW);
      expect(card).toMatchObject({
        affected: "npm › lodash",
        kevDueAt: daysAgo(-5).toISOString().slice(0, 10),
        description: "lodash merge allows prototype pollution.",
      });
      const breakdown = await getSeverityBreakdown(db, ids.alice, "all", NOW);
      expect(Object.fromEntries(breakdown.map((b) => [b.severity, b.count]))).toEqual({ critical: 2, high: 1 });
    });

    it("buckets 12 months by ISO week and follows the selected period", async () => {
      const weeks = await getDailyPublications(db, ids.alice, "all", NOW, "12m");
      expect(weeks.length).toBeGreaterThanOrEqual(52);
      expect(weeks.every((w) => new Date(`${w.day}T00:00:00Z`).getUTCDay() === 1)).toBe(true); // Mondays
      expect(weeks.reduce((sum, p) => sum + p.critical + p.high + p.medium + p.low + p.unknown, 0)).toBe(4);
      expect(await getDailyPublications(db, ids.alice, "all", NOW, "7d")).toHaveLength(7);
      expect(parseDashboardPeriod("90d")).toBe("90d");
      expect(parseDashboardPeriod("1y")).toBe("30d");
    });

    it("ranks vendors and CWE of the period, and lists the CVSS × EPSS points", async () => {
      expect(await getTopVendors(db, ids.alice, "all", NOW)).toEqual([
        { value: "f5", count: 1 },
        { value: "lodash", count: 1 },
        { value: "nginx", count: 1 },
      ]);
      expect(await getTopVendors(db, ids.alice, "all", NOW, "90d")).toEqual([
        { value: "lodash", count: 2 },
        { value: "f5", count: 1 },
        { value: "nginx", count: 1 },
      ]);
      expect(await getTopCwes(db, ids.alice, "all", NOW, "90d")).toEqual([
        { value: "CWE-1321", count: 2 },
        { value: "CWE-444", count: 1 },
      ]);
      // CWE-506 (MAL-2026-0005) is left out of the catalogue ranking, kept in "mine" (bob uses evil-pkg).
      expect(await getTopCwes(db, ids.bob, "mine", NOW, "90d")).toEqual([
        { value: "CWE-1321", count: 1 },
        { value: "CWE-506", count: 1 },
      ]);
      const risk = await getRiskMatrix(db, ids.alice, "all", NOW, "90d");
      expect(risk.map((r) => r.id)).toEqual(["CVE-2026-0001", "CVE-2026-0003"]); // both scores required
    });
  });

  describe("explorer", () => {
    const search = (userId: string, params: Record<string, string>) =>
      searchVulnerabilities(db, userId, parseExplorerFilters(params));

    it("searches full text and by alias", async () => {
      expect((await search(ids.alice, { q: "smuggling" })).rows.map((r) => r.id)).toEqual(["CVE-2026-0002"]);
      expect((await search(ids.alice, { q: "GHSA-29MW-WPGM-HMR9" })).rows.map((r) => r.id)).toEqual(["CVE-2026-0001"]);
      expect((await search(ids.alice, { q: "CVE-2026-0003" })).rows.map((r) => r.id)).toEqual(["CVE-2026-0003"]);
    });

    it("applies filters and hides rejected entries by default", async () => {
      expect((await search(ids.alice, {})).total).toBe(4);
      expect((await search(ids.alice, { rejected: "1" })).total).toBe(5);
      expect((await search(ids.alice, { severity: "critical,high" })).rows.map((r) => r.id)).toEqual([
        "CVE-2026-0001",
        "CVE-2026-0002",
        "MAL-2026-0005",
      ]);
      expect((await search(ids.alice, { kev: "1" })).rows.map((r) => r.id)).toEqual(["CVE-2026-0001"]);
      expect((await search(ids.alice, { malware: "1" })).rows.map((r) => r.id)).toEqual(["MAL-2026-0005"]);
      expect((await search(ids.alice, { source: "cve5" })).rows.map((r) => r.id)).toEqual(["CVE-2026-0003"]);
      expect((await search(ids.alice, { ecosystem: "Debian" })).rows.map((r) => r.id)).toEqual(["CVE-2026-0002"]);
      expect((await search(ids.alice, { epssMin: "50" })).rows.map((r) => r.id)).toEqual(["CVE-2026-0001"]);
      expect((await search(ids.alice, { from: "2026-11-01", to: "2026-11-30" })).rows.map((r) => r.id)).toEqual([
        "CVE-2026-0003",
      ]);
      expect((await search(ids.alice, { priority: "1", sort: "priority" })).rows.map((r) => r.id)).toEqual([
        "CVE-2026-0001",
        "MAL-2026-0005",
      ]);
    });

    it("filters by product or package name and lists each row's products, the user's components first", async () => {
      await db.insert(affectedProducts).values([
        {
          vulnId: "CVE-2026-0003",
          source: "nvd",
          sourceId: "CVE-2026-0003",
          vendor: "microsoft",
          product: "windows_11",
          matchKind: "cpe",
        },
        {
          vulnId: "CVE-2026-0003",
          source: "cve5",
          sourceId: "CVE-2026-0003",
          vendor: "f5",
          product: "nginx",
          matchKind: "cna",
          status: "unaffected",
        },
      ]);
      try {
        const ids_ = async (params: Record<string, string>) => (await search(ids.alice, params)).rows.map((r) => r.id);
        expect(await ids_({ product: "Windows 11" })).toEqual(["CVE-2026-0003"]);
        expect(await ids_({ product: "lodash" })).toEqual(["CVE-2026-0001"]);
        // Only listed as unaffected by the CNA: not a product of CVE-2026-0003.
        expect(await ids_({ product: "nginx" })).toEqual(["CVE-2026-0002"]);
        expect(explorerQueryString(parseExplorerFilters({ product: "windows_11", vendor: "microsoft" }))).toBe(
          "vendor=microsoft&product=windows_11",
        );

        const products = await getVulnProducts(db, ids.alice, [
          "CVE-2026-0001",
          "CVE-2026-0002",
          "CVE-2026-0003",
          "MAL-2026-0005",
        ]);
        expect(products.get("CVE-2026-0001")).toEqual([
          { kind: "package", ecosystem: "npm", name: "lodash", isMine: true },
        ]);
        // Alice's Debian 12 release is affected by the nginx package of CVE-2026-0002.
        expect(products.get("CVE-2026-0002")).toEqual([
          { kind: "package", ecosystem: "Debian", name: "nginx", isMine: true },
        ]);
        expect(products.get("CVE-2026-0003")).toEqual([
          { kind: "product", vendor: "microsoft", product: "windows_11", isMine: false },
        ]);
        expect(products.get("MAL-2026-0005")).toEqual([]);
      } finally {
        await db.delete(affectedProducts);
      }
    });

    it("orders every sort with nulls last, an id tie-breaker and P0 last", async () => {
      const ids_ = async (params: Record<string, string>) => (await search(ids.alice, params)).rows.map((r) => r.id);
      expect(await ids_({ sort: "priority" })).toEqual([
        "CVE-2026-0001",
        "MAL-2026-0005",
        "CVE-2026-0002",
        "CVE-2026-0003",
      ]);
      expect(await ids_({ sort: "priority", rejected: "1" })).toEqual([
        "CVE-2026-0001",
        "MAL-2026-0005",
        "CVE-2026-0002",
        "CVE-2026-0003",
        "CVE-2026-0004",
      ]);
      expect(await ids_({ sort: "priority", priority: "0,1" })).toEqual([
        "CVE-2026-0001",
        "MAL-2026-0005",
        "CVE-2026-0004",
      ]);
      expect(await ids_({ sort: "cvss_desc" })).toEqual([
        "CVE-2026-0001",
        "CVE-2026-0002",
        "CVE-2026-0003",
        "MAL-2026-0005",
      ]);
      expect(await ids_({ sort: "epss_desc" })).toEqual([
        "CVE-2026-0001",
        "CVE-2026-0003",
        "CVE-2026-0002",
        "MAL-2026-0005",
      ]);
      expect(await ids_({ sort: "modified_desc" })).toEqual([
        "CVE-2026-0001",
        "CVE-2026-0002",
        "CVE-2026-0003",
        "MAL-2026-0005",
      ]);
      expect(await ids_({ sort: "published_asc" })).toEqual([
        "CVE-2026-0003",
        "MAL-2026-0005",
        "CVE-2026-0002",
        "CVE-2026-0001",
      ]);
      expect(await ids_({ sort: "epss_asc" })).toEqual([
        "CVE-2026-0003",
        "CVE-2026-0001",
        "CVE-2026-0002",
        "MAL-2026-0005",
      ]);
      expect(await ids_({ sort: "severity_desc" })).toEqual([
        "CVE-2026-0001",
        "MAL-2026-0005",
        "CVE-2026-0002",
        "CVE-2026-0003",
      ]);
      expect(await ids_({ sort: "severity_asc" })).toEqual([
        "CVE-2026-0003",
        "CVE-2026-0002",
        "CVE-2026-0001",
        "MAL-2026-0005",
      ]);
      // "kev" in `sources` goes with is_kev (set by merge); the extra condition never widens the result.
      expect(await ids_({ source: "kev" })).toEqual([]);
    });

    it("sorts identifiers in natural order, unrated severities last in both directions", async () => {
      await db.insert(vulnerabilities).values([
        { id: "CVE-1999-1000", title: "zz natural", severity: "unknown" },
        { id: "CVE-1999-999", title: "zz natural", severity: "low" },
        { id: "CVE-1998-5000", title: "zz natural", severity: "none" },
        { id: "GHSA-aaaa-bbbb-cccc", title: "zz natural", severity: "high" },
      ]);
      try {
        const ids_ = async (sort: string) => (await search(ids.alice, { q: "natural", sort })).rows.map((r) => r.id);
        expect(await ids_("id_asc")).toEqual(["CVE-1998-5000", "CVE-1999-999", "CVE-1999-1000", "GHSA-aaaa-bbbb-cccc"]);
        expect(await ids_("id_desc")).toEqual([
          "GHSA-aaaa-bbbb-cccc",
          "CVE-1999-1000",
          "CVE-1999-999",
          "CVE-1998-5000",
        ]);
        expect(await ids_("severity_asc")).toEqual([
          "CVE-1999-999",
          "GHSA-aaaa-bbbb-cccc",
          "CVE-1998-5000",
          "CVE-1999-1000",
        ]);
      } finally {
        await db.execute(sql`delete from vulnerabilities where title = 'zz natural'`);
      }
    });

    it("ranks a relevance search among the most recent capped matches only", async () => {
      const day = 86_400_000;
      const base = new Date("2000-01-01T00:00:00Z").getTime();
      // One strong but oldest match, then EXPLORER_COUNT_CAP + 1 weaker and more recent ones.
      await db
        .insert(vulnerabilities)
        .values({ id: "ZZ-OLDEST", title: "zebrafish zebrafish zebrafish", publishedAt: new Date(base - day) });
      await db.execute(sql`
        insert into vulnerabilities (id, title, description, published_at)
        select 'ZZ-' || lpad(g::text, 5, '0'), case when g = ${EXPLORER_COUNT_CAP + 1} then 'zebrafish zebrafish' else 'other' end, 'about zebrafish',
          ${new Date(base).toISOString()}::timestamptz + g * interval '1 minute'
        from generate_series(1, ${EXPLORER_COUNT_CAP + 1}) g`);
      try {
        const result = await search(ids.alice, { q: "zebrafish", sort: "relevance" });
        expect(result).toMatchObject({ total: EXPLORER_COUNT_CAP, isTotalCapped: true });
        expect(result.rows[0]?.id).toBe(`ZZ-${String(EXPLORER_COUNT_CAP + 1).padStart(5, "0")}`);
        expect(result.rows.map((r) => r.id)).not.toContain("ZZ-OLDEST");
        // Below the cap the whole match set is ranked.
        expect(
          (await search(ids.alice, { q: "zebrafish", to: "1999-12-31", sort: "relevance" })).rows.map((r) => r.id),
        ).toEqual(["ZZ-OLDEST"]);
        // The deepest reachable page still lies inside the ranked set.
        expect(
          (await search(ids.alice, { q: "zebrafish", page: String(EXPLORER_MAX_PAGE), sort: "relevance" })).rows,
        ).toHaveLength(EXPLORER_PAGE_SIZE);
      } finally {
        await db.execute(sql`delete from vulnerabilities where id like 'ZZ-%'`);
      }
    }, 60_000);

    it("restricts 'affects my components' to the user's projects", async () => {
      expect((await search(ids.alice, { mine: "1" })).rows.map((r) => r.id).sort()).toEqual([
        "CVE-2026-0001",
        "CVE-2026-0002",
      ]);
      expect((await search(ids.bob, { mine: "1" })).rows.map((r) => r.id).sort()).toEqual([
        "CVE-2026-0001",
        "MAL-2026-0005",
      ]);
    });

    it("drops invalid filter values instead of failing", () => {
      const f = parseExplorerFilters({
        severity: "critical,bogus",
        page: "-3",
        sort: "drop table",
        epssMin: "abc",
        source: "x",
      });
      expect(f).toMatchObject({ severity: [], page: 1, sort: "published_desc", epssMin: undefined, source: undefined });
    });

    it("sorts newest first by default, search or not", () => {
      expect(parseExplorerFilters({ q: "log4j" })).toMatchObject({ sort: "published_desc" });
      expect(parseExplorerFilters({ q: "log4j", sort: "" })).toMatchObject({ sort: "published_desc" });
      expect(parseExplorerFilters({ q: "log4j", sort: "relevance" })).toMatchObject({ sort: "relevance" });
      expect(explorerQueryString(parseExplorerFilters({ sort: "published_desc" }))).toBe("");
      expect(explorerQueryString(parseExplorerFilters({ q: "log4j" }), { page: 2 })).toBe("q=log4j&page=2");
      expect(explorerQueryString(parseExplorerFilters({ sort: "priority" }))).toBe("sort=priority");
    });

    it("exports CSV protected against formula injection", async () => {
      const rows = await exportVulnerabilities(db, ids.alice, parseExplorerFilters({ kev: "1" }));
      expect(rows).toHaveLength(1);
      expect(csvCell('=HYPERLINK("x")')).toBe(`"'=HYPERLINK(""x"")"`);
      expect(csvCell("-1+2")).toBe(`"'-1+2"`);
      expect(csvCell(null)).toBe(`""`);
      expect(toCsv(["a", "b"], [[1, "@x"]])).toBe(`"a","b"\r\n"1","'@x"\r\n`);
    });
  });

  describe("vulnerability page", () => {
    it("resolves canonical ids and aliases", async () => {
      expect(await resolveVulnerabilityId(db, "CVE-2026-0001")).toBe("CVE-2026-0001");
      expect(await resolveVulnerabilityId(db, "cve-2026-0001")).toBe("CVE-2026-0001");
      expect(await resolveVulnerabilityId(db, "GHSA-29MW-wpgm-hmr9")).toBe("CVE-2026-0001");
      expect(await resolveVulnerabilityId(db, "CVE-1999-9999")).toBeNull();
      expect(await resolveVulnerabilityId(db, "")).toBeNull();
    });

    it("loads the detail with aliases and packages", async () => {
      const detail = await getVulnerabilityDetail(db, "CVE-2026-0001");
      expect(detail?.aliases).toEqual(["GHSA-29mw-wpgm-hmr9"]);
      expect(detail?.packages.map((p) => p.name)).toEqual(["lodash"]);
      expect(await getVulnerabilityDetail(db, "nope")).toBeNull();
    });
  });

  describe("triage", () => {
    it("records history and audit, and ignores no-op updates", async () => {
      expect(
        await setTriage(db, {
          projectId: ids.projectA,
          vulnId: "CVE-2026-0001",
          status: "in_progress",
          note: "Mise à jour planifiée",
          userId: ids.alice,
        }),
      ).toBe(true);
      expect(
        await setTriage(db, {
          projectId: ids.projectA,
          vulnId: "CVE-2026-0001",
          status: "in_progress",
          note: "Mise à jour planifiée",
          userId: ids.alice,
        }),
      ).toBe(false);
      expect(
        await setTriage(db, {
          projectId: ids.projectA,
          vulnId: "CVE-2026-0001",
          status: "fixed",
          note: null,
          userId: ids.alice,
        }),
      ).toBe(true);
      const history = await getTriageHistory(db, "CVE-2026-0001", [ids.projectA]);
      expect(history.map((h) => [h.fromStatus, h.toStatus])).toEqual([
        ["in_progress", "fixed"],
        [null, "in_progress"],
      ]);
      expect(await getTriageHistory(db, "CVE-2026-0001", [])).toEqual([]);
      const audits = await db.select().from(auditLog).where(eq(auditLog.action, "triage.update"));
      expect(audits).toHaveLength(2);
      // Closed triage: no longer open for alice, still open for bob's project.
      expect((await getDashboardStats(db, ids.alice, "mine", NOW)).openP1P2).toBe(0);
      expect((await listProjectVulnerabilities(db, ids.projectA)).rows.map((v) => v.vulnId)).toEqual(["CVE-2026-0002"]);
      expect((await listProjectVulnerabilities(db, ids.projectA, { includeClosed: true })).total).toBe(2);
      const all = await listProjectVulnerabilities(db, ids.projectA, { includeClosed: true, includeDistroFixed: true });
      expect(all.rows.map((v) => [v.vulnId, v.isDistroFixed, v.components])).toEqual([
        ["CVE-2026-0001", false, ["lodash"]],
        ["CVE-2026-0002", false, ["Debian:12"]],
        ["CVE-2026-0003", true, ["Debian:12"]],
      ]);
      expect((await getUntriagedAffected(db, ids.bob)).length).toBe(2);
      await db.delete(triageHistory);
      await db.delete(triage);
    });

    it("lists the most urgent matches per component and hides distro-fixed ones by default", async () => {
      const ofDebian = async (options: Parameters<typeof listProjectMatches>[2]) =>
        (await listProjectMatches(db, ids.projectA, options))
          .filter((m) => m.componentId === ids.debian)
          .map((m) => m.vulnId);
      expect(await ofDebian({ perComponent: 50 })).toEqual(["CVE-2026-0002"]);
      expect(await ofDebian({ perComponent: 50, includeDistroFixed: true })).toEqual([
        "CVE-2026-0002",
        "CVE-2026-0003",
      ]);
      expect(await ofDebian({ perComponent: 1, includeDistroFixed: true })).toEqual(["CVE-2026-0002"]);
      expect(await listProjectMatches(db, ids.projectA, { perComponent: 1, includeDistroFixed: true })).toHaveLength(2);
    });
  });

  describe("components and projects mutations", () => {
    it("clears stale matches when the identity changes", async () => {
      const component = normalizeComponentInput(
        componentInputSchema.parse({ kind: "package", ecosystem: "npm", name: "lodash-es" }),
      );
      await updateComponent(db, { projectId: ids.projectA, componentId: ids.lodash, component });
      expect(
        (await listProjectMatches(db, ids.projectA, { perComponent: 50, includeDistroFixed: true })).filter(
          (m) => m.componentId === ids.lodash,
        ),
      ).toHaveLength(0);
      // Another project's component cannot be edited through this project.
      await expect(
        updateComponent(db, { projectId: ids.projectA, componentId: ids.lodashB, component }),
      ).rejects.toBeInstanceOf(ProjectError);
    });

    it("deletes components and projects with an audit trail", async () => {
      await expect(
        deleteComponent(db, { projectId: ids.projectA, componentId: ids.lodashB, userId: ids.alice }),
      ).rejects.toBeInstanceOf(ProjectError);
      await deleteComponent(db, { projectId: ids.projectA, componentId: ids.debian, userId: ids.alice });
      const extra = await createProject(db, { teamId: ids.teamA, name: "Temp", description: null, userId: ids.alice });
      await expect(
        createProject(db, { teamId: ids.teamA, name: "Temp", description: null, userId: ids.alice }),
      ).rejects.toBeInstanceOf(ProjectError);
      await deleteProject(db, { projectId: extra, userId: ids.alice });
      const actions = (await db.select({ action: auditLog.action }).from(auditLog)).map((a) => a.action);
      expect(actions).toEqual(expect.arrayContaining(["component.delete", "project.delete", "project.create"]));
    });

    it("mutes projects per user", async () => {
      await setProjectMute(db, { userId: ids.alice, projectId: ids.projectA, muted: true });
      await setProjectMute(db, { userId: ids.alice, projectId: ids.projectA, muted: true });
      expect((await listMutedProjects(db, ids.alice)).map((p) => p.name)).toEqual(["API"]);
      expect(await listMutedProjects(db, ids.bob)).toEqual([]);
      await setProjectMute(db, { userId: ids.alice, projectId: ids.projectA, muted: false });
      expect(await listMutedProjects(db, ids.alice)).toEqual([]);
    });
  });

  describe("autocomplete", () => {
    it("suggests package and product names", async () => {
      await db.insert(packageDictionary).values([
        { ecosystem: "npm", name: "lodash", vulnCount: 10 },
        { ecosystem: "npm", name: "lodash.merge", vulnCount: 2 },
        { ecosystem: "npm", name: "react", vulnCount: 1 },
        { ecosystem: "PyPI", name: "lodash-py", vulnCount: 1 },
      ]);
      await db.insert(productDictionary).values([
        { vendor: "apache", product: "http_server", vulnCount: 300 },
        { vendor: "f5", product: "nginx", vulnCount: 40 },
      ]);
      expect((await suggestPackages(db, "npm", "loda")).map((s) => s.name)).toEqual(["lodash", "lodash.merge"]);
      expect(await suggestPackages(db, "npm", "l")).toEqual([]);
      expect(await suggestPackages(db, "npm", "%_")).toEqual([]);
      expect((await suggestProducts(db, "http server")).map((s) => s.product)).toEqual(["http_server"]);
      expect((await suggestProducts(db, "nginx")).map((s) => s.vendor)).toEqual(["f5"]);
    });
  });

  describe("inbox and settings", () => {
    it("lists, counts and marks notifications of the user only", async () => {
      const [n1, n2] = await db
        .insert(notifications)
        .values([
          {
            userId: ids.alice,
            kind: "new_match",
            projectId: ids.projectA,
            componentId: ids.lodash,
            vulnId: "CVE-2026-0001",
          },
          { userId: ids.alice, kind: "kev_added", projectId: ids.projectA, vulnId: "CVE-2026-0001" },
          {
            userId: ids.bob,
            kind: "malware",
            projectId: ids.projectB,
            componentId: ids.lodashB,
            vulnId: "MAL-2026-0005",
          },
          // Stale notification for a project alice cannot see: hidden.
          { userId: ids.alice, kind: "malware", projectId: ids.projectB, vulnId: "MAL-2026-0005" },
        ])
        .returning();
      expect(await countUnread(db, ids.alice)).toBe(2);
      expect((await listNotifications(db, ids.alice, { kind: "kev_added" })).map((n) => n.id)).toEqual([n2!.id]);
      // Bob cannot mark alice's notifications.
      expect(await markNotificationsRead(db, ids.bob, [n1!.id])).toBe(0);
      expect(await markNotificationsRead(db, ids.alice, [n1!.id])).toBe(1);
      const list = await listNotifications(db, ids.alice);
      expect(list.map((n) => n.id)).toEqual([n2!.id, n1!.id]);
      expect(await markAllNotificationsRead(db, ids.alice)).toBe(2);
      expect(await countUnread(db, ids.alice)).toBe(0);
      expect(await countUnread(db, ids.bob)).toBe(1);
    });

    it("stores notification preferences", async () => {
      expect((await getNotificationPrefs(db, ids.alice)).emailEnabled).toBe(false);
      await saveNotificationPrefs(db, ids.alice, {
        inAppThreshold: "high",
        emailEnabled: true,
        emailMode: "immediate",
        emailThreshold: "priority",
      });
      await saveNotificationPrefs(db, ids.alice, {
        inAppThreshold: "priority",
        emailEnabled: true,
        emailMode: "daily",
        emailThreshold: "priority",
      });
      expect(await getNotificationPrefs(db, ids.alice)).toEqual({
        inAppThreshold: "priority",
        emailEnabled: true,
        emailMode: "daily",
        emailThreshold: "priority",
      });
    });
  });

  describe("sync overview", () => {
    it("reports source health and the first-sync history of each source", async () => {
      await db.insert(syncState).values([
        { source: "nvd", status: "ok", lastSuccessAt: NOW },
        {
          source: "nvd-history",
          cursor: JSON.stringify({ anchor: "2026-12-01T00:00:00.000Z", coveredFrom: "2025-12-01T00:00:00.000Z" }),
        },
        {
          source: "ghsa-history",
          cursor: JSON.stringify({
            anchor: "2026-12-01T00:00:00.000Z",
            coveredFrom: "2026-11-24T00:00:00.000Z",
            type: "malware",
            after: "Y3Vyc29y",
          }),
        },
        {
          source: "cve5-backfill",
          cursor: JSON.stringify({
            anchor: "2026-12-01T00:00:00.000Z",
            recentDays: 30,
            baseline: { url: "u", date: "2026-12-01", processed: 1200 },
          }),
        },
        {
          source: "osv:Debian",
          cursor: JSON.stringify({ modified: "2026-12-19T00:00:00Z", ecosystems: ["Debian:12"] }),
        },
      ]);
      await db.insert(syncRuns).values([
        { source: "nvd", job: "nvd.incremental", startedAt: daysAgo(2), status: "error", error: "boom" },
        { source: "nvd", job: "nvd.incremental", startedAt: daysAgo(1), status: "ok", itemsProcessed: 42 },
      ]);
      const overview = await getSyncOverview(db, { historyYears: 2, now: NOW });
      expect(overview.sources.find((s) => s.source === "nvd")?.lastRun).toMatchObject({
        status: "ok",
        itemsProcessed: 42,
      });
      expect(overview.history.nvd).toEqual({
        isStarted: true,
        coveredFrom: new Date("2025-12-01T00:00:00.000Z"),
        limit: new Date("2024-12-01T00:00:00.000Z"),
        ratio: 0.5,
        isComplete: false,
      });
      expect(overview.history.ghsa).toMatchObject({ isStarted: true, type: "malware", isComplete: false });
      expect(overview.history.cve5).toEqual({
        recentDays: 30,
        baseline: { date: "2026-12-01", processed: 1200 },
        isComplete: false,
      });
      expect(overview.osvFolders).toEqual([
        { folder: "Debian", modified: "2026-12-19T00:00:00Z", ecosystems: ["Debian:12"] },
      ]);

      expect(await getNvdHistorySummary(db, { historyYears: 1, now: NOW })).toMatchObject({
        coveredFrom: new Date("2025-12-01T00:00:00.000Z"),
        isComplete: true,
      });
    });
  });
});

import { eq } from "drizzle-orm";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  auditLog,
  components,
  emailOutbox,
  epssHistory,
  notifications,
  projects,
  syncRuns,
  syncState,
  user,
  vulnerabilities,
} from "@/lib/db/schema";
import { getEnv } from "@/lib/env";
import { insertUserWithPersonalTeam } from "@/lib/auth/provisioning";
import { getSourcesFreshness, isSourceStale } from "@/lib/sync/stale-sources";
import { createTestDb } from "@/lib/test/pglite";
import { checkStaleSources, maintenanceJobs, purgeOldData, renderStaleSourcesEmail } from "./maintenance";
import { allJobs } from "./registry";
import { QUEUES } from "./types";

const NOW = new Date("2026-06-15T12:00:00Z");
const daysAgo = (days: number) => new Date(NOW.getTime() - days * 86_400_000);
const hoursAgo = (hours: number) => new Date(NOW.getTime() - hours * 3_600_000);
const env = { ...getEnv(), SMTP_HOST: "smtp.test", BETTER_AUTH_URL: "https://tocsin.example.org" };

describe("maintenance jobs (PGlite)", () => {
  let db: Awaited<ReturnType<typeof createTestDb>>;

  beforeAll(async () => {
    db = await createTestDb();
  }, 60_000);
  afterAll(async () => db?.close());

  it("registers both jobs as stately crons", () => {
    expect(allJobs.map((j) => j.queue)).toEqual(
      expect.arrayContaining([QUEUES.maintenancePurge, QUEUES.maintenanceStaleSources]),
    );
    for (const job of maintenanceJobs) {
      expect(job.policy).toBe("stately");
      expect(job.cron).toBeTruthy();
    }
  });

  describe("purgeOldData", () => {
    it("deletes expired rows only, keeping the latest run of each source/job", async () => {
      const { userId } = await insertUserWithPersonalTeam(db.db, {
        email: "reader@example.org",
        name: "Reader",
        role: "user",
        account: { providerId: "credential", passwordHash: "x" },
      });
      await db.db
        .insert(vulnerabilities)
        .values([{ id: "CVE-2020-0001" }, { id: "CVE-2020-0002" }, { id: "CVE-2020-0003" }]);

      const [keptLatest] = await db.db
        .insert(syncRuns)
        .values({ source: "kev", job: "kev.refresh", startedAt: daysAgo(200), status: "ok" })
        .returning();
      await db.db.insert(syncRuns).values([
        { source: "nvd", job: "nvd.incremental", startedAt: daysAgo(120), status: "ok" },
        { source: "nvd", job: "nvd.incremental", startedAt: daysAgo(100), status: "ok" },
        { source: "nvd", job: "nvd.incremental", startedAt: daysAgo(10), status: "ok" },
        { source: "nvd", job: "nvd.backfill", startedAt: daysAgo(150), status: "ok" },
      ]);
      await db.db.insert(epssHistory).values([
        { cveId: "CVE-2020-0001", scoreDate: daysAgo(500).toISOString().slice(0, 10), score: 0.1, percentile: 0.5 },
        { cveId: "CVE-2020-0001", scoreDate: daysAgo(30).toISOString().slice(0, 10), score: 0.2, percentile: 0.6 },
      ]);
      await db.db.insert(notifications).values([
        { userId, kind: "new_match", vulnId: "CVE-2020-0001", createdAt: daysAgo(200), readAt: daysAgo(199) },
        { userId, kind: "new_match", vulnId: "CVE-2020-0002", createdAt: daysAgo(200) }, // unread: kept
        { userId, kind: "new_match", vulnId: "CVE-2020-0003", createdAt: daysAgo(10), readAt: daysAgo(9) },
      ]);
      await db.db.insert(emailOutbox).values([
        { dedupeKey: "a", to: "a@example.org", subject: "s", text: "t", status: "sent", createdAt: daysAgo(40) },
        { dedupeKey: "b", to: "b@example.org", subject: "s", text: "t", status: "failed", createdAt: daysAgo(40) },
        { dedupeKey: "c", to: "c@example.org", subject: "s", text: "t", status: "pending", createdAt: daysAgo(40) },
        { dedupeKey: "d", to: "d@example.org", subject: "s", text: "t", status: "sent", createdAt: daysAgo(5) },
      ]);
      await db.db.insert(auditLog).values([
        { action: "old", createdAt: daysAgo(400) },
        { action: "recent", createdAt: daysAgo(100) },
      ]);

      // Batch size 1 exercises the batching loop.
      const result = await purgeOldData(db.db, env, { now: NOW, batchSize: 1 });
      expect(result).toEqual({ syncRuns: 2, epssHistory: 1, notifications: 1, emailOutbox: 2, auditLog: 1 });

      const runs = await db.db.select({ id: syncRuns.id, job: syncRuns.job }).from(syncRuns);
      expect(runs.map((r) => r.job).sort()).toEqual(["kev.refresh", "nvd.backfill", "nvd.incremental"]);
      expect(runs.some((r) => r.id === keptLatest!.id)).toBe(true);
      expect((await db.db.select().from(epssHistory)).length).toBe(1);
      expect((await db.db.select({ v: notifications.vulnId }).from(notifications)).map((n) => n.v).sort()).toEqual([
        "CVE-2020-0002",
        "CVE-2020-0003",
      ]);
      expect((await db.db.select({ k: emailOutbox.dedupeKey }).from(emailOutbox)).map((m) => m.k).sort()).toEqual([
        "c",
        "d",
      ]);
      expect((await db.db.select({ a: auditLog.action }).from(auditLog)).map((a) => a.a)).toEqual(["recent"]);

      // Idempotent; 0 disables a purge.
      expect(
        await purgeOldData(
          db.db,
          { ...env, RETENTION_AUDIT_LOG_DAYS: 0 },
          { now: new Date(NOW.getTime() + 365 * 86_400_000) },
        ),
      ).toMatchObject({ auditLog: 0 });
    });
  });

  describe("stale sources", () => {
    beforeEach(async () => {
      await db.db.delete(syncState);
      await db.db.delete(syncRuns);
      await db.db.delete(emailOutbox);
    });

    it("applies the per-source thresholds", () => {
      expect(isSourceStale({ source: "nvd", lastSuccessAt: hoursAgo(1.9), isBackfilling: false }, NOW)).toBe(false);
      expect(isSourceStale({ source: "nvd", lastSuccessAt: hoursAgo(2.1), isBackfilling: false }, NOW)).toBe(true);
      expect(isSourceStale({ source: "epss", lastSuccessAt: hoursAgo(47), isBackfilling: false }, NOW)).toBe(false);
      expect(isSourceStale({ source: "nvd", lastSuccessAt: null, isBackfilling: false }, NOW)).toBe(false);
      expect(isSourceStale({ source: "nvd", lastSuccessAt: hoursAgo(10), isBackfilling: true }, NOW)).toBe(false);
      expect(
        isSourceStale({ source: "osv", lastSuccessAt: hoursAgo(48), isBackfilling: false, isActive: false }, NOW),
      ).toBe(false);
    });

    it("ignores sources mid-backfill and OSV without distribution packages", async () => {
      await db.db.insert(syncState).values([
        { source: "nvd", lastSuccessAt: hoursAgo(5), status: "running" },
        { source: "cve5", lastSuccessAt: hoursAgo(5), status: "running" },
        { source: "osv", lastSuccessAt: hoursAgo(40), status: "ok" },
        { source: "kev", lastSuccessAt: hoursAgo(1), status: "ok" },
      ]);
      await db.db.insert(syncRuns).values([
        { source: "nvd", job: QUEUES.nvdBackfill, startedAt: hoursAgo(1), status: "running" },
        // Lost backfill (killed worker): no longer suppresses the warning.
        { source: "cve5", job: QUEUES.cve5Backfill, startedAt: hoursAgo(30), status: "running" },
      ]);
      const stale = (await getSourcesFreshness(db.db, NOW)).filter((f) => f.isStale).map((f) => f.source);
      expect(stale).toEqual(["cve5"]);
    });

    it("alerts active admins once per incident and closes the incident on recovery", async () => {
      const { userId: adminId, personalTeamId } = await insertUserWithPersonalTeam(db.db, {
        email: "admin@example.org",
        name: "Admin",
        role: "admin",
        account: { providerId: "credential", passwordHash: "x" },
      });
      await insertUserWithPersonalTeam(db.db, {
        email: "banned-admin@example.org",
        name: "Banned",
        role: "admin",
        account: { providerId: "credential", passwordHash: "x" },
      });
      await db.db.update(user).set({ banned: true }).where(eq(user.email, "banned-admin@example.org"));
      const [project] = await db.db
        .insert(projects)
        .values({ organizationId: personalTeamId, name: "Servers" })
        .returning();
      await db.db.insert(components).values({ projectId: project!.id, kind: "os", ecosystem: "Debian:12" });
      await db.db.insert(syncState).values([
        { source: "ghsa", lastSuccessAt: hoursAgo(4), status: "error", stats: { other: 1 } },
        { source: "osv", lastSuccessAt: hoursAgo(20), status: "ok" },
        { source: "epss", lastSuccessAt: hoursAgo(3), status: "ok" },
      ]);

      const first = await checkStaleSources(db.db, env, NOW);
      expect(first.opened.sort()).toEqual(["ghsa", "osv"]);
      const mails = await db.db.select().from(emailOutbox);
      expect(mails.map((m) => m.to)).toEqual(["admin@example.org"]);
      expect(mails[0]).toMatchObject({ userId: adminId, subject: "[tocsin] 2 late sources" });
      expect(mails[0]!.text).toContain("https://tocsin.example.org/admin/sync");

      // Same incident: nothing new.
      expect(await checkStaleSources(db.db, env, new Date(NOW.getTime() + 3_600_000))).toEqual({
        opened: [],
        closed: [],
        emailsQueued: 0,
      });
      expect(await db.db.select().from(emailOutbox)).toHaveLength(1);

      // ghsa recovers: incident closed, other stats kept.
      await db.db.update(syncState).set({ lastSuccessAt: NOW }).where(eq(syncState.source, "ghsa"));
      expect((await checkStaleSources(db.db, env, NOW)).closed).toEqual(["ghsa"]);
      const [ghsa] = await db.db.select({ stats: syncState.stats }).from(syncState).where(eq(syncState.source, "ghsa"));
      expect(ghsa?.stats).toEqual({ other: 1 });

      // ghsa late again later: new incident, new e-mail.
      const later = new Date(NOW.getTime() + 5 * 3_600_000);
      const again = await checkStaleSources(db.db, env, later);
      expect(again).toMatchObject({ opened: ["ghsa"], emailsQueued: 1 });
    });

    it("opens the incident without e-mail when SMTP is not configured", async () => {
      await insertUserWithPersonalTeam(db.db, {
        email: "admin2@example.org",
        name: "Admin 2",
        role: "admin",
        account: { providerId: "credential", passwordHash: "x" },
      });
      await db.db.insert(syncState).values({ source: "kev", lastSuccessAt: hoursAgo(7), status: "error" });
      const result = await checkStaleSources(db.db, { ...env, SMTP_HOST: undefined }, NOW);
      expect(result).toEqual({ opened: ["kev"], closed: [], emailsQueued: 0 });
      expect((await getSourcesFreshness(db.db, NOW)).find((f) => f.source === "kev")?.alert).toMatchObject({
        lastSuccessAt: hoursAgo(7).toISOString(),
      });
    });
  });

  it("renders the alert e-mail with escaped content", () => {
    const email = renderStaleSourcesEmail(
      [
        {
          source: "kev",
          lastSuccessAt: hoursAgo(7),
          thresholdHours: 6,
          isBackfilling: false,
          isStale: true,
          alert: null,
        },
      ],
      "https://x.example/",
      "fr",
    );
    expect(email.subject).toBe("[tocsin] Source en retard : CISA KEV");
    expect(email.text).toContain("CISA KEV : dernier succès le");
    expect(email.html).toContain('href="https://x.example/admin/sync"');
    const en = renderStaleSourcesEmail(
      [
        {
          source: "kev",
          lastSuccessAt: hoursAgo(7),
          thresholdHours: 6,
          isBackfilling: false,
          isStale: true,
          alert: null,
        },
      ],
      "https://x.example/",
      "en",
    );
    expect(en.subject).toBe("[tocsin] Late source: CISA KEV");
    expect(en.html).toContain('<html lang="en">');
  });
});

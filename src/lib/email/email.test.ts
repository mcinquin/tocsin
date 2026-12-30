import { eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { accountInvitations, emailOutbox, notificationPreferences, notifications, user } from "@/lib/db/schema";
import { matchComponents, matchVulnerabilities } from "@/lib/matching";
import { createComponent, createProject, createTeam, createUser, ingest, record } from "@/lib/matching/testing";
import { createNotifications, sendDailyDigests } from "@/lib/notifications";
import { createTestDb } from "@/lib/test/pglite";
import { queueInvitationEmail } from "./invitation";
import {
  CLAIM_LEASE_MS,
  isPermanentSmtpError,
  MAX_ATTEMPTS,
  nextAttemptAfter,
  processOutbox,
  queueEmail,
} from "./outbox";
import { escapeHtml, renderInvitationEmail, renderNotificationsEmail } from "./templates";
import { isEmailEnabled, type MailTransport } from "./transport";

const env = { SMTP_HOST: "smtp.test", BETTER_AUTH_URL: "https://tocsin.example.org", DEFAULT_LOCALE: "fr" as const };
const MIN = 60_000;

const okTransport = () => {
  const sent: Array<Parameters<MailTransport["sendMail"]>[0]> = [];
  return { sent, transport: { sendMail: async (m) => void sent.push(m) } satisfies MailTransport };
};
const failingTransport: MailTransport = { sendMail: async () => Promise.reject(new Error("421 try again later")) };

describe("templates", () => {
  it("escapes every dynamic value and builds absolute links", () => {
    expect(escapeHtml(`<a href="x">'&'</a>`)).toBe("&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;");
    const email = renderNotificationsEmail(
      [
        {
          kind: "new_match",
          vulnId: "GHSA-<x>",
          vulnTitle: `<script>alert("x")</script>`,
          severity: "critical",
          priority: 1,
          projectName: "Proj & <b>Co</b>",
          componentLabel: "evil@1.0.0\r\nBcc: someone",
        },
      ],
      { baseUrl: env.BETTER_AUTH_URL, mode: "immediate", locale: "fr" },
    );
    expect(email.html).not.toContain("<script>");
    expect(email.html).not.toContain("<b>Co</b>");
    expect(email.html).toContain("&lt;script&gt;");
    expect(email.html).toContain("https://tocsin.example.org/vulns/GHSA-%3Cx%3E");
    expect(email.html).toContain("https://tocsin.example.org/inbox");
    expect(email.subject).not.toMatch(/[\r\n]/);
    expect(email.text).toContain("sévérité : Critique");
    expect(email.html).toContain('<html lang="fr">');
  });

  it("renders notifications in the recipient's language", () => {
    const item = {
      kind: "kev_added",
      vulnId: "CVE-2026-1",
      vulnTitle: null,
      severity: "high",
      priority: 1,
      projectName: "Web",
      componentLabel: null,
    } as const;
    const en = renderNotificationsEmail([item], { baseUrl: env.BETTER_AUTH_URL, mode: "immediate", locale: "en" });
    expect(en.subject).toBe("[tocsin] Added to the KEV catalog: CVE-2026-1");
    expect(en.text).toContain("A new vulnerability affects your projects.");
    expect(en.text).toContain("P1 · severity: High");
    expect(en.html).toContain('<html lang="en">');
    const daily = renderNotificationsEmail([item, { ...item, vulnId: "CVE-2026-2" }], {
      baseUrl: env.BETTER_AUTH_URL,
      mode: "daily",
      locale: "fr",
    });
    expect(daily.subject).toBe("[tocsin] Récapitulatif quotidien : 2 notifications");
  });

  it("renders the invitation e-mail in English", () => {
    const email = renderInvitationEmail({
      link: "https://tocsin.example.org/invite/abc",
      expiresAt: new Date("2027-01-01T10:00:00Z"),
      team: { name: "Ops", isPersonal: false },
      role: "viewer",
      inviterName: "Ada",
      locale: "en",
    });
    expect(email.subject).toBe("[tocsin] Invitation to create your account");
    expect(email.text).toContain("Ada invites you to create an account on tocsin, in the team “Ops” (role: viewer).");
    expect(email.html).toContain("Create my account");
  });

  it("renders the invitation e-mail in French with the link", () => {
    const email = renderInvitationEmail({
      link: "https://tocsin.example.org/invite/abc?x=<y>",
      expiresAt: new Date("2027-01-01T10:00:00Z"),
      team: { name: "<Ops>", isPersonal: false },
      role: "admin",
      locale: "fr",
    });
    expect(email.subject).toContain("Invitation");
    expect(email.text).toContain("https://tocsin.example.org/invite/abc?x=<y>");
    expect(email.html).toContain("&lt;Ops&gt;");
    expect(email.html).not.toContain("x=<y>");
    expect(email.text).toContain("administrateur");
  });

  it("isEmailEnabled depends on SMTP_HOST", () => {
    expect(isEmailEnabled({ SMTP_HOST: undefined })).toBe(false);
    expect(isEmailEnabled({ SMTP_HOST: "smtp.test" })).toBe(true);
  });
});

describe("backoff", () => {
  it("follows 1, 5, 30 min, 2 h, 12 h then fails", () => {
    const now = new Date("2026-01-01T00:00:00Z");
    const delays = [1, 2, 3, 4, 5].map((n) => (nextAttemptAfter(n, now)?.getTime() ?? 0) - now.getTime());
    expect(delays).toEqual([1 * MIN, 5 * MIN, 30 * MIN, 120 * MIN, 720 * MIN]);
    expect(nextAttemptAfter(MAX_ATTEMPTS, now)).toBeNull();
  });
});

describe("outbox and digest (PGlite)", () => {
  let ctx: Awaited<ReturnType<typeof createTestDb>>;
  beforeAll(async () => {
    ctx = await createTestDb();
  }, 60_000);
  afterAll(async () => ctx?.close());

  const outboxRow = async (dedupeKey: string) =>
    (await ctx.db.select().from(emailOutbox).where(eq(emailOutbox.dedupeKey, dedupeKey)))[0];

  it("queues once per dedupe key and sends due messages", async () => {
    const message = { dedupeKey: "test:1", to: "bob@example.org", subject: "Hello", text: "Hi", html: "<p>Hi</p>" };
    expect(await queueEmail(ctx.db, message)).toBe(true);
    expect(await queueEmail(ctx.db, message)).toBe(false);
    const { sent, transport } = okTransport();
    const result = await processOutbox(ctx.db, {
      transport,
      from: "tocsin <t@example.org>",
      now: new Date(Date.now() + 1000),
    });
    expect(result).toEqual({ sent: 1, retried: 0, failed: 0 });
    expect(sent[0]).toMatchObject({
      to: "bob@example.org",
      from: "tocsin <t@example.org>",
      subject: "Hello",
      html: "<p>Hi</p>",
    });
    expect(await outboxRow("test:1")).toMatchObject({ status: "sent", attempts: 1 });
  });

  it("fails at once on a permanent SMTP rejection, but retries auth errors", async () => {
    const smtpError = (code: number) => Object.assign(new Error(`${code} rejected`), { responseCode: code });
    expect(isPermanentSmtpError(smtpError(550))).toBe(true);
    expect(isPermanentSmtpError(smtpError(553))).toBe(true);
    expect(isPermanentSmtpError(smtpError(535))).toBe(false);
    expect(isPermanentSmtpError(smtpError(451))).toBe(false);
    expect(isPermanentSmtpError(new Error("ECONNREFUSED"))).toBe(false);

    const now = new Date("2026-04-01T00:00:00Z");
    await queueEmail(ctx.db, { dedupeKey: "test:550", to: "nobody@example.org", subject: "S", text: "T" }, now);
    const rejecting: MailTransport = { sendMail: async () => Promise.reject(smtpError(550)) };
    expect(await processOutbox(ctx.db, { transport: rejecting, from: "f@example.org", now })).toEqual({
      sent: 0,
      retried: 0,
      failed: 1,
    });
    expect(await outboxRow("test:550")).toMatchObject({ status: "failed", attempts: 1, lastError: "550 rejected" });
  });

  it("retries with backoff and marks failed after 6 attempts", async () => {
    let now = new Date("2026-03-01T00:00:00Z");
    await queueEmail(ctx.db, { dedupeKey: "test:fail", to: "x@example.org", subject: "S", text: "T" }, now);
    const expected = [1, 5, 30, 120, 720];
    for (const [i, minutes] of expected.entries()) {
      const result = await processOutbox(ctx.db, { transport: failingTransport, from: "f@example.org", now });
      expect(result.retried).toBe(1);
      const row = await outboxRow("test:fail");
      expect(row).toMatchObject({ status: "pending", attempts: i + 1, lastError: "421 try again later" });
      expect(row?.nextAttemptAt.getTime()).toBe(now.getTime() + minutes * MIN);
      // Not due yet: nothing happens.
      expect(
        await processOutbox(ctx.db, {
          transport: failingTransport,
          from: "f@example.org",
          now: new Date(now.getTime() + minutes * MIN - 1),
        }),
      ).toEqual({
        sent: 0,
        retried: 0,
        failed: 0,
      });
      now = new Date(now.getTime() + minutes * MIN);
    }
    const last = await processOutbox(ctx.db, { transport: failingTransport, from: "f@example.org", now });
    expect(last.failed).toBe(1);
    expect(await outboxRow("test:fail")).toMatchObject({ status: "failed", attempts: 6 });
  });

  it("sends each message once when runs overlap, and retries a message whose run died after the lease", async () => {
    const now = new Date("2026-04-01T00:00:00Z");
    for (const i of [1, 2, 3])
      await queueEmail(ctx.db, { dedupeKey: `overlap:${i}`, to: `o${i}@example.org`, subject: "S", text: "T" }, now);
    const sent: string[] = [];
    const slowTransport: MailTransport = {
      sendMail: async (m) => void (await new Promise((r) => setTimeout(r, 5)), sent.push(m.to)),
    };
    const runs = await Promise.all(
      [1, 2, 3].map(() => processOutbox(ctx.db, { transport: slowTransport, from: "f@example.org", now })),
    );
    expect(runs.reduce((total, run) => total + run.sent, 0)).toBe(3);
    expect(sent.sort()).toEqual(["o1@example.org", "o2@example.org", "o3@example.org"]);

    // A run that crashes between claim and send leaves the row pending with a lease.
    await queueEmail(ctx.db, { dedupeKey: "overlap:crash", to: "crash@example.org", subject: "S", text: "T" }, now);
    const crashing: MailTransport = { sendMail: () => new Promise(() => {}) }; // never settles
    void processOutbox(ctx.db, { transport: crashing, from: "f@example.org", now });
    await new Promise((r) => setTimeout(r, 50));
    const { sent: retrySent, transport } = okTransport();
    expect(
      await processOutbox(ctx.db, {
        transport,
        from: "f@example.org",
        now: new Date(now.getTime() + CLAIM_LEASE_MS - 1),
      }),
    ).toEqual({ sent: 0, retried: 0, failed: 0 });
    expect(
      await processOutbox(ctx.db, { transport, from: "f@example.org", now: new Date(now.getTime() + CLAIM_LEASE_MS) }),
    ).toEqual({ sent: 1, retried: 0, failed: 0 });
    expect(retrySent.map((m) => m.to)).toEqual(["crash@example.org"]);
  });

  it("queues invitation e-mails only when SMTP is configured, and scrubs them once sent", async () => {
    const input = {
      invitationId: "00000000-0000-4000-8000-000000000001",
      email: "new@example.org",
      link: "https://tocsin.example.org/invite/SECRET",
      expiresAt: new Date(),
    };
    await ctx.db.insert(accountInvitations).values({
      id: input.invitationId,
      email: input.email,
      tokenHash: "hash-1",
      expiresAt: new Date(Date.now() + 86_400_000),
    });
    expect(await queueInvitationEmail(ctx.db, input, { SMTP_HOST: undefined, DEFAULT_LOCALE: "fr" })).toBe(false);
    expect(await queueInvitationEmail(ctx.db, input, { SMTP_HOST: "smtp.test", DEFAULT_LOCALE: "fr" })).toBe(true);
    const key = `invitation:${input.invitationId}`;
    expect((await outboxRow(key))?.text).toContain("SECRET");
    const { sent, transport } = okTransport();
    await processOutbox(ctx.db, { transport, from: "f@example.org", now: new Date(Date.now() + 1000) });
    expect(sent.some((m) => m.text.includes("SECRET"))).toBe(true);
    const row = await outboxRow(key);
    expect(row?.status).toBe("sent");
    expect(row?.text).not.toContain("SECRET");
    expect(row?.html).toBeNull();
  });

  it("never mails an invitation revoked after it was queued", async () => {
    const input = {
      invitationId: "00000000-0000-4000-8000-000000000002",
      email: "late@example.org",
      link: "https://tocsin.example.org/invite/REVOKED",
      expiresAt: new Date(),
    };
    await ctx.db.insert(accountInvitations).values({
      id: input.invitationId,
      email: input.email,
      tokenHash: "hash-2",
      expiresAt: new Date(Date.now() + 86_400_000),
      revokedAt: new Date(),
    });
    expect(await queueInvitationEmail(ctx.db, input, { SMTP_HOST: "smtp.test", DEFAULT_LOCALE: "fr" })).toBe(true);
    const { sent, transport } = okTransport();
    await processOutbox(ctx.db, { transport, from: "f@example.org", now: new Date(Date.now() + 1000) });
    expect(sent.some((m) => m.text.includes("REVOKED"))).toBe(false);
    const row = await outboxRow(`invitation:${input.invitationId}`);
    expect(row).toMatchObject({ status: "failed", lastError: "invitation no longer valid" });
    expect(row?.text).not.toContain("REVOKED");
  });

  it("builds a daily digest above the e-mail threshold and marks emailed_at", async () => {
    const teamId = await createTeam(ctx.db);
    const projectId = await createProject(ctx.db, teamId);
    const daily = await createUser(ctx.db, { teamId, email: "daily@example.org" });
    const strict = await createUser(ctx.db, { teamId, email: "strict@example.org" });
    await ctx.db.insert(notificationPreferences).values([
      { userId: daily, emailEnabled: true, emailMode: "daily", emailThreshold: "all" },
      { userId: strict, emailEnabled: true, emailMode: "daily", emailThreshold: "priority" },
    ]);
    await matchComponents(ctx.db, [
      await createComponent(ctx.db, projectId, { kind: "package", ecosystem: "npm", name: "minimist" }),
    ]);
    const { changes } = await matchVulnerabilities(
      ctx.db,
      await ingest(ctx.db, [
        record({
          source: "ghsa",
          sourceId: "GHSA-2222-3333-4444",
          title: "Prototype pollution",
          packages: [{ ecosystem: "npm", name: "minimist", vulnerableRange: "< 1.2.6" }],
        }),
      ]),
    );
    await createNotifications(ctx.db, { changes }, { env });
    // The digest follows the recipient's saved language rather than DEFAULT_LOCALE.
    await ctx.db.update(user).set({ locale: "en" }).where(eq(user.id, daily));

    const now = new Date(Date.now() + 60_000);
    expect(await sendDailyDigests(ctx.db, { env: { ...env, SMTP_HOST: undefined }, now })).toEqual({
      users: 0,
      emailsQueued: 0,
      notifications: 0,
    });
    const result = await sendDailyDigests(ctx.db, { env, now });
    expect(result).toEqual({ users: 2, emailsQueued: 1, notifications: 1 });
    const [digest] = await ctx.db.select().from(emailOutbox).where(eq(emailOutbox.to, "daily@example.org"));
    expect(digest?.subject).toBe("[tocsin] Daily summary: 1 notification");
    expect(digest?.text).toContain("https://tocsin.example.org/vulns/GHSA-2222-3333-4444");
    const [own] = await ctx.db.select().from(notifications).where(eq(notifications.userId, daily));
    expect(own?.emailedAt).not.toBeNull();
    const [strictOwn] = await ctx.db.select().from(notifications).where(eq(notifications.userId, strict));
    expect(strictOwn?.emailedAt).toBeNull();

    expect((await sendDailyDigests(ctx.db, { env, now })).emailsQueued).toBe(0);
    // Older than 24 h: ignored.
    expect((await sendDailyDigests(ctx.db, { env, now: new Date(now.getTime() + 2 * 86_400_000) })).notifications).toBe(
      0,
    );
  });
});

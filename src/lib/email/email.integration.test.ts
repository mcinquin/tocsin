import net from "node:net";
import { eq } from "drizzle-orm";
import { createTransport } from "nodemailer";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { createAccountInvitation } from "@/lib/auth/invitations";
import { insertTeam, insertUserWithPersonalTeam } from "@/lib/auth/provisioning";
import { emailOutbox, notificationPreferences, notifications } from "@/lib/db/schema";
import { getEnv, type Env } from "@/lib/env";
import { logger } from "@/lib/logger";
import { matchComponents, matchVulnerabilities } from "@/lib/matching";
import { createComponent, createProject, createTeam, createUser, ingest, record } from "@/lib/matching/testing";
import { createNotifications, sendDailyDigests } from "@/lib/notifications";
import { IT, mailpitApi, type MailpitSummary } from "@/lib/test/integration";
import { createTestDb } from "@/lib/test/pglite";
import { runNotifyEmail } from "@/worker/jobs/notify";
import { queueInvitationEmail } from "./invitation";
import { processOutbox, queueEmail } from "./outbox";
import { renderNotificationsEmail } from "./templates";
import { getTransport, resetTransportCache, type MailTransport } from "./transport";

/** Real SMTP delivery (nodemailer → Mailpit from docker-compose.test.yml), asserted via the Mailpit API. */

const BASE_URL = "https://tocsin.example.org";
const FROM = "tocsin <tocsin@example.org>";
const MIN = 60_000;

const smtpEnv = (overrides: Partial<Env> = {}): Env => ({
  ...getEnv(),
  SMTP_HOST: IT.smtpHost,
  SMTP_PORT: IT.smtpPort,
  SMTP_SECURE: false,
  SMTP_USER: undefined,
  SMTP_PASSWORD: undefined,
  SMTP_FROM: FROM,
  BETTER_AUTH_URL: BASE_URL,
  DEFAULT_LOCALE: "fr",
  ...overrides,
});

/** A fresh nodemailer transport (not the memoized one) with short timeouts. */
const transportTo = (port: number, host: string = IT.smtpHost): MailTransport =>
  createTransport({
    host,
    port,
    secure: false,
    connectionTimeout: 2_000,
    greetingTimeout: 2_000,
    socketTimeout: 5_000,
  });

const send = (
  db: Awaited<ReturnType<typeof createTestDb>>["db"],
  transport: MailTransport = transportTo(IT.smtpPort),
  now = new Date(Date.now() + 1000),
) => processOutbox(db, { transport, from: FROM, now });

const addresses = (list: MailpitSummary["To"] | null) => (list ?? []).map((a) => a.Address);

/** The header block of a raw RFC 5322 message. */
const headerBlock = (raw: string) => raw.slice(0, raw.search(/\r?\n\r?\n/));

async function closedPort(): Promise<number> {
  const server = net.createServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as net.AddressInfo;
  await new Promise<void>((resolve) => server.close(() => resolve()));
  return port;
}

describe("e-mail delivery through Mailpit", () => {
  let ctx: Awaited<ReturnType<typeof createTestDb>>;

  beforeAll(async () => {
    ctx = await createTestDb();
  }, 60_000);

  afterAll(async () => {
    await mailpitApi.chaos({});
    resetTransportCache();
    await ctx?.close();
  });

  beforeEach(async () => {
    await mailpitApi.chaos({});
    await mailpitApi.deleteAll();
    // Isolate tests: nothing left pending from a previous one.
    await ctx.db.delete(emailOutbox);
  });

  it("delivers the invitation e-mail (worker job, SMTP_FROM, French text, link) and scrubs it from the outbox", async () => {
    const { userId: adminId } = await insertUserWithPersonalTeam(ctx.db, {
      email: "admin@example.org",
      name: "Admin Élodie",
      role: "admin",
      account: { providerId: "credential", passwordHash: "x" },
    });
    const team = await insertTeam(ctx.db, { name: "Équipe <Sécu> & Ops", ownerId: adminId });
    const invitation = await createAccountInvitation(ctx.db, {
      email: "Invitee@Example.org",
      organizationId: team.id,
      role: "admin",
      invitedBy: adminId,
      baseUrl: BASE_URL,
    });
    expect(
      await queueInvitationEmail(
        ctx.db,
        {
          invitationId: invitation.id,
          email: invitation.email,
          link: invitation.link,
          expiresAt: invitation.expiresAt,
          organizationId: team.id,
          role: "admin",
          invitedBy: adminId,
        },
        smtpEnv(),
      ),
    ).toBe(true);

    // Same path as the worker: runNotifyEmail → getTransport(env) → processOutbox.
    resetTransportCache();
    const result = await runNotifyEmail({ db: ctx.db, env: smtpEnv(), log: logger, send: async () => {} });
    expect(result).toEqual({ sent: 1, retried: 0, failed: 0 });

    const [summary] = await mailpitApi.waitFor(1);
    expect(summary).toBeDefined();
    const message = await mailpitApi.get(summary!.ID);
    expect(message.From).toEqual({ Name: "tocsin", Address: "tocsin@example.org" });
    expect(addresses(message.To)).toEqual(["invitee@example.org"]);
    expect(message.Subject).toBe("[tocsin] Invitation à créer votre compte");
    expect(message.Text).toContain("Admin Élodie vous invite à créer un compte sur tocsin");
    expect(message.Text).toContain("« Équipe <Sécu> & Ops » (rôle : administrateur)");
    expect(message.Text).toContain(invitation.link);
    expect(message.Text).toMatch(/expire le .+ \(UTC\)/);
    const invitePrefix = `${BASE_URL}/invite/`;
    expect(invitation.link.startsWith(invitePrefix)).toBe(true);
    expect(invitation.link.slice(invitePrefix.length)).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(message.HTML).toContain(`href="${invitation.link}"`);
    expect(message.HTML).toContain("Équipe &lt;Sécu&gt; &amp; Ops");
    expect(message.HTML).not.toContain("<Sécu>");

    // The token only travels in the body: never in a header.
    const raw = await mailpitApi.raw(summary!.ID);
    expect(headerBlock(raw)).not.toContain(invitation.token);
    const headers = await mailpitApi.headers(summary!.ID);
    expect(Object.keys(headers).map((h) => h.toLowerCase())).not.toEqual(expect.arrayContaining(["bcc", "x-mailer"]));
    expect(headers["Content-Type"]?.[0]).toMatch(/multipart\/alternative/);

    const [row] = await ctx.db
      .select()
      .from(emailOutbox)
      .where(eq(emailOutbox.dedupeKey, `invitation:${invitation.id}`));
    expect(row).toMatchObject({ status: "sent", attempts: 1, html: null });
    expect(row?.text).not.toContain(invitation.token);
  });

  it("delivers an immediate notification e-mail with absolute links", async () => {
    const teamId = await createTeam(ctx.db);
    const projectId = await createProject(ctx.db, teamId, { name: "Portail <client>" });
    const userId = await createUser(ctx.db, { teamId, email: "immediate@example.org" });
    await ctx.db
      .insert(notificationPreferences)
      .values({ userId, emailEnabled: true, emailMode: "immediate", emailThreshold: "all" });
    await matchComponents(ctx.db, [
      await createComponent(ctx.db, projectId, { kind: "package", ecosystem: "npm", name: "lodash" }),
    ]);
    const { changes } = await matchVulnerabilities(
      ctx.db,
      await ingest(ctx.db, [
        record({
          source: "ghsa",
          sourceId: "GHSA-aaaa-bbbb-cccc",
          title: "Prototype pollution in lodash",
          packages: [{ ecosystem: "npm", name: "lodash", vulnerableRange: "< 4.17.21" }],
        }),
      ]),
    );
    const created = await createNotifications(ctx.db, { changes }, { env: smtpEnv() });
    expect(created.emailsQueued).toBe(1);

    expect(await send(ctx.db)).toEqual({ sent: 1, retried: 0, failed: 0 });
    const [summary] = await mailpitApi.waitFor(1);
    const message = await mailpitApi.get(summary!.ID);
    expect(addresses(message.To)).toEqual(["immediate@example.org"]);
    expect(message.Subject).toMatch(/^\[tocsin\] Nouvelle correspondance : GHSA-aaaa-bbbb-cccc/);
    expect(message.Text).toContain("Une nouvelle vulnérabilité concerne vos projets.");
    expect(message.Text).toContain(`${BASE_URL}/vulns/GHSA-aaaa-bbbb-cccc`);
    expect(message.Text).toContain(`Boîte de réception : ${BASE_URL}/inbox`);
    expect(message.HTML).toContain("Portail &lt;client&gt;");
    const [own] = await ctx.db.select().from(notifications).where(eq(notifications.userId, userId));
    expect(own?.emailedAt).not.toBeNull();
  });

  it("delivers the daily digest", async () => {
    const teamId = await createTeam(ctx.db);
    const projectId = await createProject(ctx.db, teamId);
    const userId = await createUser(ctx.db, { teamId, email: "digest@example.org" });
    await ctx.db
      .insert(notificationPreferences)
      .values({ userId, emailEnabled: true, emailMode: "daily", emailThreshold: "all" });
    await matchComponents(ctx.db, [
      await createComponent(ctx.db, projectId, { kind: "package", ecosystem: "npm", name: "minimatch" }),
    ]);
    const { changes } = await matchVulnerabilities(
      ctx.db,
      await ingest(ctx.db, [
        record({
          source: "ghsa",
          sourceId: "GHSA-dddd-eeee-ffff",
          title: "ReDoS in minimatch",
          packages: [{ ecosystem: "npm", name: "minimatch", vulnerableRange: "< 3.0.5" }],
        }),
      ]),
    );
    await createNotifications(ctx.db, { changes }, { env: smtpEnv() });
    expect(await send(ctx.db)).toEqual({ sent: 0, retried: 0, failed: 0 }); // daily mode: nothing immediate

    const now = new Date(Date.now() + 60_000);
    expect((await sendDailyDigests(ctx.db, { env: smtpEnv(), now })).emailsQueued).toBe(1);
    expect(await send(ctx.db, undefined, new Date(now.getTime() + 1000))).toEqual({ sent: 1, retried: 0, failed: 0 });
    const [summary] = await mailpitApi.waitFor(1);
    const message = await mailpitApi.get(summary!.ID);
    expect(addresses(message.To)).toEqual(["digest@example.org"]);
    expect(message.Subject).toBe("[tocsin] Récapitulatif quotidien : 1 notification");
    expect(message.Text).toContain("Voici les notifications des dernières 24 heures concernant vos projets.");
    expect(message.Text).toContain(`${BASE_URL}/vulns/GHSA-dddd-eeee-ffff`);
  });

  it("never lets CR/LF in a subject or a dynamic value inject headers or recipients", async () => {
    const rendered = renderNotificationsEmail(
      [
        {
          kind: "new_match",
          vulnId: "CVE-2026-0001",
          vulnTitle: "t",
          severity: "high",
          priority: 2,
          projectName: "p",
          componentLabel: "evil@1.0\r\nBcc: victim@example.org",
        },
      ],
      { baseUrl: BASE_URL, mode: "immediate", locale: "fr" },
    );
    await queueEmail(ctx.db, { dedupeKey: "inject:template", to: "target@example.org", ...rendered });
    // Raw subject straight into the outbox: the transport must neutralize it too.
    await queueEmail(ctx.db, {
      dedupeKey: "inject:raw",
      to: "target@example.org",
      subject: "Hello\r\nBcc: victim@example.org\r\nX-Injected: 1",
      text: "body",
    });
    expect((await send(ctx.db)).sent).toBe(2);

    const messages = await mailpitApi.waitFor(2);
    expect(messages).toHaveLength(2);
    for (const summary of messages) {
      expect(addresses(summary.To)).toEqual(["target@example.org"]);
      expect(addresses(summary.Cc)).toEqual([]);
      expect(addresses(summary.Bcc)).toEqual([]);
      const headers = await mailpitApi.headers(summary.ID);
      expect(headers).not.toHaveProperty("X-Injected");
      expect(headers).not.toHaveProperty("Bcc");
    }
  });

  it("retries with backoff when the SMTP server is unreachable, then delivers once it is back", async () => {
    await queueEmail(ctx.db, { dedupeKey: "retry:down", to: "retry@example.org", subject: "Réessai", text: "corps" });
    const now = new Date(Date.now() + 1000);
    const down = await send(ctx.db, transportTo(await closedPort()), now);
    expect(down).toEqual({ sent: 0, retried: 1, failed: 0 });
    const [row] = await ctx.db.select().from(emailOutbox).where(eq(emailOutbox.dedupeKey, "retry:down"));
    expect(row).toMatchObject({ status: "pending", attempts: 1 });
    expect(row?.lastError).toMatch(/ECONNREFUSED/);
    expect(row?.nextAttemptAt.getTime()).toBe(now.getTime() + 1 * MIN);

    // Not due yet: the good transport is not even tried.
    expect(await send(ctx.db, undefined, new Date(now.getTime() + MIN - 1))).toEqual({
      sent: 0,
      retried: 0,
      failed: 0,
    });
    expect(await send(ctx.db, undefined, new Date(now.getTime() + MIN))).toEqual({ sent: 1, retried: 0, failed: 0 });
    expect(await mailpitApi.waitFor(1)).toHaveLength(1);
    expect((await ctx.db.select().from(emailOutbox).where(eq(emailOutbox.dedupeKey, "retry:down")))[0]).toMatchObject({
      status: "sent",
      attempts: 2,
      lastError: null,
    });
  });

  it("retries on an SMTP 4xx reply (Mailpit chaos) and records the server error", async () => {
    await mailpitApi.chaos({ Recipient: { ErrorCode: 451, Probability: 100 } });
    await queueEmail(ctx.db, { dedupeKey: "retry:451", to: "busy@example.org", subject: "S", text: "T" });
    const now = new Date(Date.now() + 1000);
    expect(await send(ctx.db, undefined, now)).toEqual({ sent: 0, retried: 1, failed: 0 });
    const [row] = await ctx.db.select().from(emailOutbox).where(eq(emailOutbox.dedupeKey, "retry:451"));
    expect(row?.lastError).toMatch(/451/);
    expect(await mailpitApi.list()).toHaveLength(0);

    await mailpitApi.chaos({});
    expect(await send(ctx.db, undefined, new Date(now.getTime() + MIN))).toEqual({ sent: 1, retried: 0, failed: 0 });
    expect(await mailpitApi.waitFor(1)).toHaveLength(1);
  });

  it("does not leak SMTP credentials into the message or the outbox error", async () => {
    resetTransportCache();
    const env = smtpEnv({ SMTP_USER: "smtp-user", SMTP_PASSWORD: "smtp-S3cret!" });
    await queueEmail(ctx.db, { dedupeKey: "auth:ok", to: "auth@example.org", subject: "Auth", text: "T" });
    expect(
      await processOutbox(ctx.db, { transport: getTransport(env), from: FROM, now: new Date(Date.now() + 1000) }),
    ).toMatchObject({ sent: 1 });
    const [summary] = await mailpitApi.waitFor(1);
    expect(await mailpitApi.raw(summary!.ID)).not.toContain("smtp-S3cret!");

    await mailpitApi.chaos({ Authentication: { ErrorCode: 535, Probability: 100 } });
    resetTransportCache();
    await queueEmail(ctx.db, { dedupeKey: "auth:ko", to: "auth@example.org", subject: "Auth", text: "T" });
    expect(
      await processOutbox(ctx.db, { transport: getTransport(env), from: FROM, now: new Date(Date.now() + 1000) }),
    ).toMatchObject({ retried: 1 });
    const [row] = await ctx.db.select().from(emailOutbox).where(eq(emailOutbox.dedupeKey, "auth:ko"));
    expect(row?.lastError).toMatch(/535/);
    expect(row?.lastError).not.toContain("smtp-S3cret!");
    resetTransportCache();
  });

  it("sends each message exactly once when several processOutbox runs overlap", async () => {
    const recipients = Array.from({ length: 8 }, (_, i) => `concurrent-${i}@example.org`);
    for (const [i, to] of recipients.entries())
      await queueEmail(ctx.db, { dedupeKey: `concurrent:${i}`, to, subject: `Message ${i}`, text: "T" });

    const runs = await Promise.all([send(ctx.db), send(ctx.db), send(ctx.db)]);
    expect(runs.reduce((total, run) => total + run.sent, 0)).toBe(recipients.length);

    const messages = await mailpitApi.waitFor(recipients.length + 1, 2_000); // wait a bit for any duplicate
    expect(messages.flatMap((m) => addresses(m.To)).sort()).toEqual([...recipients].sort());
    const rows = await ctx.db.select().from(emailOutbox);
    expect(rows.every((row) => row.status === "sent" && row.attempts === 1)).toBe(true);
  });
});

import { sql, type SQL } from "drizzle-orm";
import type { Locale } from "@/i18n/locales";
import { getStaticTranslator, recipientLocale } from "@/i18n/translator";
import { isGlobalAdmin } from "@/lib/auth/roles";
import type { DbExecutor } from "@/lib/auth/db-types";
import { user } from "@/lib/db/schema";
import { queueEmail } from "@/lib/email/outbox";
import { appUrl, emailLayout, escapeHtml } from "@/lib/email/templates";
import { isEmailEnabled } from "@/lib/email/transport";
import type { Env } from "@/lib/env";
import { closeStaleAlert, getSourcesFreshness, openStaleAlert, type SourceFreshness } from "@/lib/sync/stale-sources";
import { defineJob, QUEUES, type JobContext, type JobDefinition } from "./types";

const DAY_MS = 86_400_000;
/** Rows deleted per statement: short transactions, no long lock on hot tables. */
export const PURGE_BATCH_SIZE = 5000;
/** Upper bound of batches per table and run; what is left goes the next day. */
export const PURGE_MAX_BATCHES = 200;

type RetentionEnv = Pick<
  Env,
  | "RETENTION_SYNC_RUNS_DAYS"
  | "RETENTION_EPSS_HISTORY_DAYS"
  | "RETENTION_READ_NOTIFICATIONS_DAYS"
  | "RETENTION_EMAIL_OUTBOX_DAYS"
  | "RETENTION_AUDIT_LOG_DAYS"
>;

export interface PurgeResult {
  syncRuns: number;
  epssHistory: number;
  notifications: number;
  emailOutbox: number;
  auditLog: number;
}

/** Runs a `with d as (delete … returning 1) select count(*)` batch until it deletes less than a batch. */
async function deleteInBatches(
  db: DbExecutor,
  batch: (limit: number) => SQL,
  options: { batchSize: number; maxBatches: number },
): Promise<number> {
  let total = 0;
  for (let i = 0; i < options.maxBatches; i++) {
    const result = await db.execute<{ n: number }>(
      sql`with d as (${batch(options.batchSize)} returning 1) select count(*)::int as n from d`,
    );
    const deleted = Number(result.rows[0]?.n ?? 0);
    total += deleted;
    if (deleted < options.batchSize) break;
  }
  return total;
}

/**
 * Deletes old operational data (each period from the environment, 0 = keep forever):
 * - `sync_runs` older than the period, always keeping the latest run of each (source, job);
 * - `epss_history` scores older than the period;
 * - read notifications created before the period;
 * - sent / failed `email_outbox` messages created before the period;
 * - `audit_log` entries older than the period.
 */
export async function purgeOldData(
  db: DbExecutor,
  env: RetentionEnv,
  options: { now?: Date; batchSize?: number; maxBatches?: number } = {},
): Promise<PurgeResult> {
  const now = options.now ?? new Date();
  const batching = {
    batchSize: options.batchSize ?? PURGE_BATCH_SIZE,
    maxBatches: options.maxBatches ?? PURGE_MAX_BATCHES,
  };
  const cutoff = (days: number) => new Date(now.getTime() - days * DAY_MS);
  const purge = (days: number, batch: (before: Date, limit: number) => SQL) =>
    days > 0 ? deleteInBatches(db, (limit) => batch(cutoff(days), limit), batching) : Promise.resolve(0);

  // Sequential on purpose: one table at a time keeps the load low.
  const syncRuns = await purge(
    env.RETENTION_SYNC_RUNS_DAYS,
    (before, limit) => sql`delete from sync_runs where id in (
      select r.id from sync_runs r
      where r.started_at < ${before}
        and exists (select 1 from sync_runs n where n.source = r.source and n.job = r.job and n.id > r.id)
      limit ${limit})`,
  );
  const epssHistory = await purge(
    env.RETENTION_EPSS_HISTORY_DAYS,
    (before, limit) => sql`delete from epss_history where ctid in (
      select ctid from epss_history where score_date < ${before.toISOString().slice(0, 10)}::date limit ${limit})`,
  );
  const notifications = await purge(
    env.RETENTION_READ_NOTIFICATIONS_DAYS,
    (before, limit) => sql`delete from notifications where id in (
      select id from notifications where read_at is not null and created_at < ${before} limit ${limit})`,
  );
  const emailOutbox = await purge(
    env.RETENTION_EMAIL_OUTBOX_DAYS,
    (before, limit) => sql`delete from email_outbox where id in (
      select id from email_outbox where status in ('sent', 'failed') and created_at < ${before} limit ${limit})`,
  );
  const auditLog = await purge(
    env.RETENTION_AUDIT_LOG_DAYS,
    (before, limit) =>
      sql`delete from audit_log where id in (select id from audit_log where created_at < ${before} limit ${limit})`,
  );
  return { syncRuns, epssHistory, notifications, emailOutbox, auditLog };
}

const SOURCE_LABELS: Record<SourceFreshness["source"], string> = {
  nvd: "NVD",
  cve5: "CVE List V5",
  ghsa: "GitHub Advisories",
  osv: "OSV (distributions)",
  kev: "CISA KEV",
  epss: "FIRST EPSS",
};

/** E-mail listing the late sources. */
export function renderStaleSourcesEmail(sources: readonly SourceFreshness[], baseUrl: string, locale: Locale) {
  const t = getStaticTranslator(locale);
  const dateTime = new Intl.DateTimeFormat(locale, { dateStyle: "short", timeStyle: "short", timeZone: "UTC" });
  const link = appUrl(baseUrl, "/admin/sync");
  const lines = sources.map((s) =>
    t("emails.staleSources.line", {
      source: SOURCE_LABELS[s.source],
      date: s.lastSuccessAt ? `${dateTime.format(s.lastSuccessAt)} UTC` : "—",
      hours: s.thresholdHours,
    }),
  );
  const subject =
    sources.length === 1
      ? t("emails.staleSources.oneSubject", { source: SOURCE_LABELS[sources[0]!.source] })
      : t("emails.staleSources.manySubject", { count: sources.length });
  const intro = t("emails.staleSources.intro");
  const outro = t("emails.staleSources.outro");
  const text = [intro, "", ...lines.map((l) => `- ${l}`), "", outro, link, ""].join("\n");
  const body = `<p style="margin:0 0 16px">${escapeHtml(intro)}</p>
<ul style="margin:0 0 16px;padding-left:20px">${lines.map((l) => `<li>${escapeHtml(l)}</li>`).join("")}</ul>
<p style="margin:0 0 8px">${escapeHtml(outro)}</p>
<p style="margin:0"><a href="${escapeHtml(link)}" style="color:#9a3412">${escapeHtml(t("emails.staleSources.open"))}</a></p>`;
  return { subject, text, html: emailLayout(locale, subject, body, escapeHtml(t("emails.staleSources.footer"))) };
}

export interface StaleCheckResult {
  /** Sources that became late during this check (alert sent). */
  opened: string[];
  /** Sources that caught up (incident closed). */
  closed: string[];
  emailsQueued: number;
}

/**
 * Detects late sources and alerts global admins once per incident: an incident opens when a
 * source becomes late (`sync_state.stats.staleAlert` is set and e-mails are queued when SMTP is
 * configured) and closes when the source succeeds again. Admins also see late sources on the
 * dashboard and the sync page.
 */
export async function checkStaleSources(
  db: DbExecutor,
  env: Pick<Env, "SMTP_HOST" | "BETTER_AUTH_URL" | "DEFAULT_LOCALE">,
  now: Date = new Date(),
): Promise<StaleCheckResult> {
  const freshness = await getSourcesFreshness(db, now);
  const result: StaleCheckResult = { opened: [], closed: [], emailsQueued: 0 };

  for (const s of freshness.filter((f) => !f.isStale && f.alert)) {
    await closeStaleAlert(db, s.source);
    result.closed.push(s.source);
  }
  const opened = freshness.filter((f) => f.isStale && !f.alert);
  if (opened.length === 0) return result;

  if (isEmailEnabled(env)) {
    const admins = (
      await db
        .select({ id: user.id, email: user.email, role: user.role, banned: user.banned, locale: user.locale })
        .from(user)
    ).filter((u) => isGlobalAdmin(u.role) && !u.banned);
    const incident = opened.map((s) => `${s.source}@${s.lastSuccessAt?.toISOString() ?? ""}`).join(",");
    for (const admin of admins) {
      const email = renderStaleSourcesEmail(
        opened,
        env.BETTER_AUTH_URL,
        recipientLocale(admin.locale, env.DEFAULT_LOCALE),
      );
      const queued = await queueEmail(
        db,
        { dedupeKey: `stale-sources:${admin.id}:${incident}`, to: admin.email, userId: admin.id, ...email },
        now,
      );
      if (queued) result.emailsQueued++;
    }
  }
  for (const s of opened) {
    await openStaleAlert(db, s.source, {
      since: now.toISOString(),
      lastSuccessAt: s.lastSuccessAt?.toISOString() ?? "",
    });
    result.opened.push(s.source);
  }
  return result;
}

/** Daily at 03:45 UTC: retention purge. */
export const maintenancePurgeJob = defineJob({
  queue: QUEUES.maintenancePurge,
  cron: "45 3 * * *",
  policy: "stately",
  retryLimit: 1,
  expireInSeconds: 3600,
  handler: async (_data, ctx: JobContext) => {
    const result = await purgeOldData(ctx.db, ctx.env);
    ctx.log.info(result, "retention purge done");
  },
});

/** Hourly: alert global admins about sources whose last success is too old. */
export const staleSourcesCheckJob = defineJob({
  queue: QUEUES.maintenanceStaleSources,
  cron: "50 * * * *",
  policy: "stately",
  retryLimit: 0,
  expireInSeconds: 600,
  handler: async (_data, ctx: JobContext) => {
    if (ctx.env.SYNC_DISABLED) return;
    const result = await checkStaleSources(ctx.db, ctx.env);
    if (result.opened.length) ctx.log.warn(result, "late sources detected");
    else if (result.closed.length) ctx.log.info(result, "late sources caught up");
  },
});

export const maintenanceJobs: JobDefinition[] = [maintenancePurgeJob, staleSourcesCheckJob];

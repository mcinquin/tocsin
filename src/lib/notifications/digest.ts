import { createHash } from "node:crypto";
import { and, asc, eq, gte, inArray, isNull, sql } from "drizzle-orm";
import type { Database } from "@/lib/db/client";
import {
  componentMatches,
  components,
  notificationPreferences,
  notifications,
  projects,
  user,
  vulnerabilities,
} from "@/lib/db/schema";
import { recipientLocale } from "@/i18n/translator";
import { queueEmail } from "@/lib/email/outbox";
import { renderNotificationsEmail, type NotificationEmailItem } from "@/lib/email/templates";
import { isEmailEnabled } from "@/lib/email/transport";
import type { Env } from "@/lib/env";
import { componentLabel } from "@/lib/queries/labels";
import { meetsThreshold } from "./thresholds";

const DAY_MS = 86_400_000;
/** At most this many notifications are listed in one digest (the inbox has the rest). */
export const DIGEST_MAX_ITEMS = 200;

export interface DigestResult {
  /** Users in daily mode considered. */
  users: number;
  /** Digest e-mails queued. */
  emailsQueued: number;
  /** Notifications marked `emailed_at`. */
  notifications: number;
}

/**
 * Daily digest (job `email.digest`): for every user with e-mail enabled in `daily` mode, gathers the
 * notifications of the last 24 h not yet e-mailed (`emailed_at is null`) that pass the user's e-mail
 * threshold, queues one summary e-mail and marks them `emailed_at` (same transaction).
 * Does nothing when SMTP is not configured.
 */
export async function sendDailyDigests(
  db: Database,
  options: { env: Pick<Env, "SMTP_HOST" | "BETTER_AUTH_URL" | "DEFAULT_LOCALE">; now?: Date },
): Promise<DigestResult> {
  const result: DigestResult = { users: 0, emailsQueued: 0, notifications: 0 };
  if (!isEmailEnabled(options.env)) return result;
  const now = options.now ?? new Date();
  const since = new Date(now.getTime() - DAY_MS);

  const recipients = await db
    .select({
      userId: user.id,
      email: user.email,
      locale: user.locale,
      threshold: notificationPreferences.emailThreshold,
    })
    .from(notificationPreferences)
    .innerJoin(user, eq(user.id, notificationPreferences.userId))
    .where(
      and(
        eq(notificationPreferences.emailEnabled, true),
        eq(notificationPreferences.emailMode, "daily"),
        sql`coalesce(${user.banned}, false) = false`,
      ),
    );
  result.users = recipients.length;

  for (const recipient of recipients) {
    const rows = await db
      .select({
        id: notifications.id,
        kind: notifications.kind,
        vulnId: vulnerabilities.id,
        title: vulnerabilities.title,
        severity: vulnerabilities.severity,
        priority: vulnerabilities.priority,
        projectName: projects.name,
        archivedAt: projects.archivedAt,
        componentKind: components.kind,
        name: components.name,
        vendor: components.vendor,
        product: components.product,
        ecosystem: components.ecosystem,
        distroFixed: componentMatches.distroFixed,
      })
      .from(notifications)
      .innerJoin(vulnerabilities, eq(vulnerabilities.id, notifications.vulnId))
      .leftJoin(projects, eq(projects.id, notifications.projectId))
      .leftJoin(components, eq(components.id, notifications.componentId))
      .leftJoin(
        componentMatches,
        and(
          eq(componentMatches.componentId, notifications.componentId),
          eq(componentMatches.vulnId, notifications.vulnId),
        ),
      )
      .where(
        and(
          eq(notifications.userId, recipient.userId),
          isNull(notifications.emailedAt),
          gte(notifications.createdAt, since),
        ),
      )
      .orderBy(asc(vulnerabilities.priority), asc(notifications.createdAt));

    // Skipped: archived projects, and pairs the distribution fixed since the notification.
    const selected = rows
      .filter((r) => !r.archivedAt && !r.distroFixed)
      .filter((r) => meetsThreshold(recipient.threshold, { severity: r.severity, priority: r.priority }))
      .slice(0, DIGEST_MAX_ITEMS);
    if (selected.length === 0) continue;

    const items = selected.map((r): NotificationEmailItem => ({
      kind: r.kind,
      vulnId: r.vulnId,
      vulnTitle: r.title,
      severity: r.severity,
      priority: r.priority,
      projectName: r.projectName,
      componentLabel: r.componentKind
        ? componentLabel({
            kind: r.componentKind,
            ecosystem: r.ecosystem,
            name: r.name,
            vendor: r.vendor,
            product: r.product,
          })
        : null,
    }));
    const ids = selected.map((r) => r.id).sort((a, b) => a - b);
    const day = now.toISOString().slice(0, 10);
    const dedupeKey = `digest:${recipient.userId}:${day}:${createHash("sha256").update(ids.join(",")).digest("hex").slice(0, 16)}`;
    const rendered = renderNotificationsEmail(items, {
      baseUrl: options.env.BETTER_AUTH_URL,
      mode: "daily",
      locale: recipientLocale(recipient.locale, options.env.DEFAULT_LOCALE),
    });
    await db.transaction(async (tx) => {
      if (await queueEmail(tx, { dedupeKey, to: recipient.email, userId: recipient.userId, ...rendered }, now))
        result.emailsQueued++;
      await tx.update(notifications).set({ emailedAt: now }).where(inArray(notifications.id, ids));
    });
    result.notifications += ids.length;
  }
  return result;
}

import { createHash } from "node:crypto";
import { and, eq, inArray, isNull, or, sql } from "drizzle-orm";
import type { Database } from "@/lib/db/client";
import {
  componentMatches,
  components,
  member,
  notificationPreferences,
  notifications,
  projectMutes,
  projects,
  user,
  vulnerabilities,
} from "@/lib/db/schema";
import type { NotificationKind, NotificationThreshold } from "@/lib/db/schema/app";
import { recipientLocale } from "@/i18n/translator";
import { queueEmail } from "@/lib/email/outbox";
import { renderNotificationsEmail, type NotificationEmailItem } from "@/lib/email/templates";
import { isEmailEnabled } from "@/lib/email/transport";
import { getEnv, type Env } from "@/lib/env";
import type { MatchChange } from "@/lib/matching/types";
import { componentLabel } from "@/lib/queries/labels";
import { DEFAULT_PREFERENCES, meetsThreshold } from "./thresholds";

/** Input of `createNotifications`: output of the matching engine and of `vuln.merge`. */
export interface NotificationEvents {
  /** New pairs of a vulnerability re-match (`MatchSummary.changes`). */
  changes?: readonly MatchChange[];
  /** Vulnerabilities whose priority changed (`mergeVulnerabilities().priorityChanged`). */
  priorityChanged?: readonly string[];
  /** Pairs already notified as `new_match` by an earlier call (skipped for `kev_added` / `priority_raised`). */
  notifiedPairs?: ReadonlyArray<{ componentId: string; vulnId: string }>;
}

export interface CreateNotificationsOptions {
  env?: Pick<Env, "SMTP_HOST" | "BETTER_AUTH_URL" | "DEFAULT_LOCALE">;
  now?: Date;
}

export interface CreateNotificationsResult {
  /** Notifications inserted (duplicates are ignored by the unique index). */
  created: number;
  /** Immediate e-mails queued in the outbox. */
  emailsQueued: number;
}

interface Candidate {
  kind: NotificationKind;
  componentId: string;
  vulnId: string;
}

interface Preferences {
  inAppThreshold: NotificationThreshold;
  emailEnabled: boolean;
  emailMode: "immediate" | "daily";
  emailThreshold: NotificationThreshold;
}

const CHUNK = 500;
const chunk = <T>(items: readonly T[], size: number): T[][] => {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) out.push(items.slice(i, i + size));
  return out;
};
const pairKey = (componentId: string, vulnId: string) => `${componentId}\u0000${vulnId}`;

/** Matches of vulnerabilities whose priority changed: `kev_added` (now in KEV) or `priority_raised` (now P1/P2). */
async function priorityCandidates(
  db: Database,
  vulnIds: readonly string[],
  skip: ReadonlySet<string>,
): Promise<Candidate[]> {
  const out: Candidate[] = [];
  for (const ids of chunk([...new Set(vulnIds)], CHUNK)) {
    const rows = await db
      .select({
        componentId: componentMatches.componentId,
        vulnId: componentMatches.vulnId,
        isKev: vulnerabilities.isKev,
      })
      .from(componentMatches)
      .innerJoin(vulnerabilities, eq(vulnerabilities.id, componentMatches.vulnId))
      .where(
        and(
          inArray(componentMatches.vulnId, ids),
          or(eq(vulnerabilities.isKev, true), inArray(vulnerabilities.priority, [1, 2])),
          eq(componentMatches.distroFixed, false),
        ),
      );
    for (const row of rows) {
      if (skip.has(pairKey(row.componentId, row.vulnId))) continue;
      out.push({ kind: row.isKev ? "kev_added" : "priority_raised", componentId: row.componentId, vulnId: row.vulnId });
    }
  }
  return out;
}

/**
 * Creates in-app notifications (and immediate e-mails) for matching events.
 *
 * - `changes`: new pairs ⇒ `new_match`, or `malware` when the vulnerability is a malicious package;
 * - `priorityChanged`: already-matched vulnerabilities now in KEV ⇒ `kev_added`, now P1/P2 ⇒ `priority_raised`
 *   (pairs that are also in `changes` are skipped: the `new_match` covers them; pairs the
 *   distribution already fixed are skipped too).
 *
 * Recipients: members of the team owning the project, minus users who muted it or are banned,
 * filtered by their in-app threshold (default `all`). Archived projects and rejected / withdrawn
 * vulnerabilities produce nothing. Idempotent (unique index, `on conflict do nothing`).
 *
 * E-mail: for users with e-mail enabled, mode `immediate` and the e-mail threshold met, one outbox
 * message per user and call (deterministic dedupe key) and `emailed_at` is set. Mode `daily` is
 * handled by `sendDailyDigests`. Notifications under the in-app threshold are never e-mailed.
 */
export async function createNotifications(
  db: Database,
  events: NotificationEvents,
  options: CreateNotificationsOptions = {},
): Promise<CreateNotificationsResult> {
  const result: CreateNotificationsResult = { created: 0, emailsQueued: 0 };
  const changes = events.changes ?? [];
  const fromChanges = new Set(
    [...changes, ...(events.notifiedPairs ?? [])].map((c) => pairKey(c.componentId, c.vulnId)),
  );
  const candidates: Candidate[] = [
    ...changes.map((c): Candidate => ({ kind: "new_match", componentId: c.componentId, vulnId: c.vulnId })),
    ...(events.priorityChanged?.length ? await priorityCandidates(db, events.priorityChanged, fromChanges) : []),
  ];
  if (candidates.length === 0) return result;

  const vulnIds = [...new Set(candidates.map((c) => c.vulnId))];
  const componentIds = [...new Set(candidates.map((c) => c.componentId))];
  const vulnRows = (
    await Promise.all(
      chunk(vulnIds, CHUNK).map((ids) =>
        db
          .select({
            id: vulnerabilities.id,
            kind: vulnerabilities.kind,
            title: vulnerabilities.title,
            severity: vulnerabilities.severity,
            priority: vulnerabilities.priority,
          })
          .from(vulnerabilities)
          .where(
            and(
              inArray(vulnerabilities.id, ids),
              eq(vulnerabilities.rejected, false),
              isNull(vulnerabilities.withdrawnAt),
            ),
          ),
      ),
    )
  ).flat();
  const componentRows = (
    await Promise.all(
      chunk(componentIds, CHUNK).map((ids) =>
        db
          .select({
            id: components.id,
            kind: components.kind,
            ecosystem: components.ecosystem,
            name: components.name,
            vendor: components.vendor,
            product: components.product,
            projectId: projects.id,
            projectName: projects.name,
            organizationId: projects.organizationId,
          })
          .from(components)
          .innerJoin(projects, eq(projects.id, components.projectId))
          .where(and(inArray(components.id, ids), isNull(projects.archivedAt))),
      ),
    )
  ).flat();
  const vulnById = new Map(vulnRows.map((v) => [v.id, v]));
  const componentById = new Map(componentRows.map((c) => [c.id, c]));

  const organizationIds = [...new Set(componentRows.map((c) => c.organizationId))];
  const projectIds = [...new Set(componentRows.map((c) => c.projectId))];
  if (organizationIds.length === 0) return result;
  const [members, mutes] = await Promise.all([
    db
      .select({
        organizationId: member.organizationId,
        userId: user.id,
        email: user.email,
        locale: user.locale,
        inAppThreshold: notificationPreferences.inAppThreshold,
        emailEnabled: notificationPreferences.emailEnabled,
        emailMode: notificationPreferences.emailMode,
        emailThreshold: notificationPreferences.emailThreshold,
      })
      .from(member)
      .innerJoin(user, eq(user.id, member.userId))
      .leftJoin(notificationPreferences, eq(notificationPreferences.userId, user.id))
      .where(and(inArray(member.organizationId, organizationIds), sql`coalesce(${user.banned}, false) = false`)),
    db.select().from(projectMutes).where(inArray(projectMutes.projectId, projectIds)),
  ]);
  const muted = new Set(mutes.map((m) => `${m.userId}\u0000${m.projectId}`));
  const membersByOrg = Map.groupBy(members, (m) => m.organizationId);
  const users = new Map(
    members.map((m) => [
      m.userId,
      {
        email: m.email,
        locale: m.locale,
        prefs: {
          inAppThreshold: m.inAppThreshold ?? DEFAULT_PREFERENCES.inAppThreshold,
          emailEnabled: m.emailEnabled ?? DEFAULT_PREFERENCES.emailEnabled,
          emailMode: m.emailMode ?? DEFAULT_PREFERENCES.emailMode,
          emailThreshold: m.emailThreshold ?? DEFAULT_PREFERENCES.emailThreshold,
        } satisfies Preferences,
      },
    ]),
  );

  const now = options.now ?? new Date();
  const rows: Array<typeof notifications.$inferInsert> = [];
  const seen = new Set<string>();
  for (const candidate of candidates) {
    const vuln = vulnById.get(candidate.vulnId);
    const component = componentById.get(candidate.componentId);
    if (!vuln || !component) continue;
    const kind: NotificationKind =
      candidate.kind === "new_match" && vuln.kind === "malware" ? "malware" : candidate.kind;
    const subject = { severity: vuln.severity, priority: vuln.priority };
    for (const recipient of membersByOrg.get(component.organizationId) ?? []) {
      if (muted.has(`${recipient.userId}\u0000${component.projectId}`)) continue;
      const prefs = users.get(recipient.userId)?.prefs ?? DEFAULT_PREFERENCES;
      if (!meetsThreshold(prefs.inAppThreshold, subject)) continue;
      const key = [recipient.userId, kind, component.id, vuln.id].join("\u0000");
      if (seen.has(key)) continue;
      seen.add(key);
      rows.push({
        userId: recipient.userId,
        kind,
        projectId: component.projectId,
        componentId: component.id,
        vulnId: vuln.id,
        createdAt: now,
      });
    }
  }

  const inserted: Array<{
    id: number;
    userId: string;
    kind: NotificationKind;
    componentId: string | null;
    vulnId: string;
  }> = [];
  for (const group of chunk(rows, CHUNK)) {
    inserted.push(
      ...(await db.insert(notifications).values(group).onConflictDoNothing().returning({
        id: notifications.id,
        userId: notifications.userId,
        kind: notifications.kind,
        componentId: notifications.componentId,
        vulnId: notifications.vulnId,
      })),
    );
  }
  result.created = inserted.length;

  const env = options.env ?? getEnv();
  if (!isEmailEnabled(env) || inserted.length === 0) return result;
  for (const [userId, items] of Map.groupBy(inserted, (n) => n.userId)) {
    const recipient = users.get(userId);
    if (!recipient || !recipient.prefs.emailEnabled || recipient.prefs.emailMode !== "immediate") continue;
    const selected = items.flatMap((n) => {
      const vuln = vulnById.get(n.vulnId);
      const component = n.componentId ? componentById.get(n.componentId) : undefined;
      if (!vuln || !component) return [];
      if (!meetsThreshold(recipient.prefs.emailThreshold, { severity: vuln.severity, priority: vuln.priority }))
        return [];
      const item: NotificationEmailItem = {
        kind: n.kind,
        vulnId: vuln.id,
        vulnTitle: vuln.title,
        severity: vuln.severity,
        priority: vuln.priority,
        projectName: component.projectName,
        componentLabel: componentLabel(component),
      };
      return [{ id: n.id, item }];
    });
    if (selected.length === 0) continue;
    const ids = selected.map((s) => s.id).sort((a, b) => a - b);
    const rendered = renderNotificationsEmail(
      selected.map((s) => s.item).sort((a, b) => a.priority - b.priority),
      {
        baseUrl: env.BETTER_AUTH_URL,
        mode: "immediate",
        locale: recipientLocale(recipient.locale, env.DEFAULT_LOCALE),
      },
    );
    const dedupeKey = `notify:${userId}:${createHash("sha256").update(ids.join(",")).digest("hex").slice(0, 32)}`;
    await db.transaction(async (tx) => {
      if (await queueEmail(tx, { dedupeKey, to: recipient.email, userId, ...rendered }, now)) result.emailsQueued++;
      await tx.update(notifications).set({ emailedAt: now }).where(inArray(notifications.id, ids));
    });
  }
  return result;
}

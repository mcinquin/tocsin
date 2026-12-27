import { and, desc, eq, inArray, isNull, or, sql } from "drizzle-orm";
import type { DbExecutor } from "@/lib/auth/db-types";
import { getDb } from "@/lib/db/client";
import { components, notifications, projects, vulnerabilities } from "@/lib/db/schema";
import type { NotificationKind } from "@/lib/db/schema/app";
import { accessibleProjectIds } from "./access";

/** Notifications shown per inbox page. */
export const INBOX_LIMIT = 100;

/** Notifications tied to a project the user can no longer see are hidden. */
function visibleTo(db: DbExecutor, userId: string) {
  return and(
    eq(notifications.userId, userId),
    or(isNull(notifications.projectId), inArray(notifications.projectId, accessibleProjectIds(db, userId))),
  );
}

/** The user's notifications, unread first then newest, optionally filtered by kind. */
export async function listNotifications(
  db: DbExecutor,
  userId: string,
  options: { kind?: NotificationKind; unreadOnly?: boolean; limit?: number } = {},
) {
  return db
    .select({
      id: notifications.id,
      kind: notifications.kind,
      createdAt: notifications.createdAt,
      readAt: notifications.readAt,
      vulnId: notifications.vulnId,
      vulnTitle: vulnerabilities.title,
      severity: vulnerabilities.severity,
      priority: vulnerabilities.priority,
      isKev: vulnerabilities.isKev,
      projectId: projects.id,
      projectName: projects.name,
      componentId: components.id,
      componentKind: components.kind,
      ecosystem: components.ecosystem,
      name: components.name,
      vendor: components.vendor,
      product: components.product,
    })
    .from(notifications)
    .innerJoin(vulnerabilities, eq(vulnerabilities.id, notifications.vulnId))
    .leftJoin(projects, eq(projects.id, notifications.projectId))
    .leftJoin(components, eq(components.id, notifications.componentId))
    .where(
      and(
        visibleTo(db, userId),
        options.kind ? eq(notifications.kind, options.kind) : undefined,
        options.unreadOnly ? isNull(notifications.readAt) : undefined,
      ),
    )
    .orderBy(sql`${notifications.readAt} is not null`, desc(notifications.createdAt), desc(notifications.id))
    .limit(Math.min(options.limit ?? INBOX_LIMIT, INBOX_LIMIT));
}

/** Number of unread notifications visible to the user. */
export async function countUnread(db: DbExecutor, userId: string): Promise<number> {
  const [row] = await db
    .select({ n: sql<number>`count(*)::int` })
    .from(notifications)
    .where(and(visibleTo(db, userId), isNull(notifications.readAt)));
  return Number(row?.n ?? 0);
}

/** Unread counter for the app shell (uses the shared database). */
export async function getUnreadCount(userId: string): Promise<number> {
  return countUnread(getDb(), userId);
}

/** Mark some of the user's notifications as read (ids of other users are ignored). */
export async function markNotificationsRead(db: DbExecutor, userId: string, ids: readonly number[]): Promise<number> {
  if (ids.length === 0) return 0;
  const rows = await db
    .update(notifications)
    .set({ readAt: new Date() })
    .where(and(eq(notifications.userId, userId), inArray(notifications.id, [...ids]), isNull(notifications.readAt)))
    .returning({ id: notifications.id });
  return rows.length;
}

/** Mark every notification of the user (optionally of one kind) as read. */
export async function markAllNotificationsRead(
  db: DbExecutor,
  userId: string,
  kind?: NotificationKind,
): Promise<number> {
  const rows = await db
    .update(notifications)
    .set({ readAt: new Date() })
    .where(
      and(
        eq(notifications.userId, userId),
        isNull(notifications.readAt),
        kind ? eq(notifications.kind, kind) : undefined,
      ),
    )
    .returning({ id: notifications.id });
  return rows.length;
}

/** Mark a notification as unread again. */
export async function markNotificationUnread(db: DbExecutor, userId: string, id: number): Promise<void> {
  await db
    .update(notifications)
    .set({ readAt: null })
    .where(and(eq(notifications.userId, userId), eq(notifications.id, id)));
}

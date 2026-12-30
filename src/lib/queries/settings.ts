import { eq } from "drizzle-orm";
import { z } from "zod";
import type { DbExecutor } from "@/lib/auth/db-types";
import { notificationPreferences } from "@/lib/db/schema";
import { getEnv } from "@/lib/env";
import { NOTIFICATION_THRESHOLDS } from "./labels";

/** Notification preferences (defaults mirror the table defaults when no row exists). */
export interface NotificationPrefs {
  inAppThreshold: (typeof NOTIFICATION_THRESHOLDS)[number];
  emailEnabled: boolean;
  emailMode: "immediate" | "daily";
  emailThreshold: (typeof NOTIFICATION_THRESHOLDS)[number];
}

export const DEFAULT_NOTIFICATION_PREFS: NotificationPrefs = {
  inAppThreshold: "all",
  emailEnabled: false,
  emailMode: "daily",
  emailThreshold: "priority",
};

/** Form schema for the preferences page. */
export const notificationPrefsSchema = z.object({
  inAppThreshold: z.enum(NOTIFICATION_THRESHOLDS),
  emailEnabled: z.preprocess((v) => v === "on" || v === "true" || v === true, z.boolean()),
  emailMode: z.enum(["immediate", "daily"]),
  emailThreshold: z.enum(NOTIFICATION_THRESHOLDS),
});

/** The user's notification preferences. */
export async function getNotificationPrefs(db: DbExecutor, userId: string): Promise<NotificationPrefs> {
  const [row] = await db
    .select()
    .from(notificationPreferences)
    .where(eq(notificationPreferences.userId, userId))
    .limit(1);
  if (!row) return DEFAULT_NOTIFICATION_PREFS;
  return {
    inAppThreshold: row.inAppThreshold,
    emailEnabled: row.emailEnabled,
    emailMode: row.emailMode,
    emailThreshold: row.emailThreshold,
  };
}

/** Insert or update the user's notification preferences. */
export async function saveNotificationPrefs(db: DbExecutor, userId: string, prefs: NotificationPrefs): Promise<void> {
  const values = { ...prefs, updatedAt: new Date() };
  await db
    .insert(notificationPreferences)
    .values({ userId, ...values })
    .onConflictDoUpdate({ target: notificationPreferences.userId, set: values });
}

/** True when outgoing e-mail is configured on the server (`SMTP_HOST`). Server-side only. */
export function isEmailConfigured(): boolean {
  return Boolean(getEnv().SMTP_HOST);
}

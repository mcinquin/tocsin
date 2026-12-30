"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { requireSession } from "@/lib/auth/guards";
import { getDb } from "@/lib/db/client";
import { markAllNotificationsRead, markNotificationsRead, markNotificationUnread } from "@/lib/queries/inbox";
import { NOTIFICATION_KINDS } from "@/lib/queries/labels";

const idSchema = z.coerce.number().int().positive();

/** Mark one notification of the current user as read. */
export async function markReadAction(rawId: number): Promise<void> {
  const session = await requireSession();
  await markNotificationsRead(getDb(), session.user.id, [idSchema.parse(rawId)]);
  revalidatePath("/inbox");
}

/** Mark one notification of the current user as unread. */
export async function markUnreadAction(rawId: number): Promise<void> {
  const session = await requireSession();
  await markNotificationUnread(getDb(), session.user.id, idSchema.parse(rawId));
  revalidatePath("/inbox");
}

/** Mark every notification of the current user as read (optionally only one kind). */
export async function markAllReadAction(rawKind: string | null): Promise<void> {
  const session = await requireSession();
  const kind = z.enum(NOTIFICATION_KINDS).nullable().catch(null).parse(rawKind);
  await markAllNotificationsRead(getDb(), session.user.id, kind ?? undefined);
  revalidatePath("/inbox");
}

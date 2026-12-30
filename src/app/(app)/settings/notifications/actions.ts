"use server";

import { revalidatePath } from "next/cache";
import { getTranslations } from "next-intl/server";
import { z } from "zod";
import { actionError, actionOk, type ActionState } from "@/components/app-shell/action-state";
import { requireProjectRole, requireSession } from "@/lib/auth/guards";
import { getDb } from "@/lib/db/client";
import { setProjectMute } from "@/lib/queries/projects";
import { notificationPrefsSchema, saveNotificationPrefs } from "@/lib/queries/settings";

/** Save the current user's notification preferences. */
export async function saveNotificationPrefsAction(_prev: ActionState, formData: FormData): Promise<ActionState> {
  const session = await requireSession();
  const parsed = notificationPrefsSchema.safeParse({
    inAppThreshold: formData.get("inAppThreshold"),
    emailEnabled: formData.get("emailEnabled") ?? false,
    emailMode: formData.get("emailMode"),
    emailThreshold: formData.get("emailThreshold"),
  });
  const t = await getTranslations("notificationSettings.prefs");
  if (!parsed.success) return actionError(t("invalid"));
  await saveNotificationPrefs(getDb(), session.user.id, parsed.data);
  revalidatePath("/settings/notifications");
  return actionOk(t("saved"));
}

/** Unmute a project for the current user. */
export async function unmuteProjectAction(rawProjectId: string): Promise<void> {
  const projectId = z.uuid().parse(rawProjectId);
  const { session } = await requireProjectRole(projectId, "viewer");
  await setProjectMute(getDb(), { userId: session.user.id, projectId, muted: false });
  revalidatePath("/settings/notifications");
  revalidatePath(`/projects/${projectId}`);
}

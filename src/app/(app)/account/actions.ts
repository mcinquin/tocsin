"use server";

import { revalidatePath } from "next/cache";
import { headers } from "next/headers";
import { and, eq } from "drizzle-orm";
import { getTranslations } from "next-intl/server";
import { z } from "zod";
import { actionError, actionOk, type ActionState } from "@/components/app-shell/action-state";
import { firstIssueMessage } from "@/i18n/validation";
import { writeAudit } from "@/lib/auth/audit";
import { requireSession } from "@/lib/auth/guards";
import { getAuth } from "@/lib/auth/server";
import { getDb } from "@/lib/db/client";
import { session as sessionTable } from "@/lib/db/schema";

// Issue messages are `errors.validation` keys.
const passwordSchema = z
  .object({
    currentPassword: z.string().min(1, "currentPasswordRequired").max(256),
    newPassword: z.string().min(12, "passwordTooShort").max(256, "passwordTooLong"),
    confirm: z.string(),
  })
  .refine((data) => data.newPassword === data.confirm, { message: "passwordMismatch", path: ["confirm"] })
  .refine((data) => data.newPassword !== data.currentPassword, { message: "passwordUnchanged", path: ["newPassword"] });

/** Change the password of a local account and revoke the other sessions. */
export async function changePasswordAction(_prev: ActionState, formData: FormData): Promise<ActionState> {
  const session = await requireSession();
  const parsed = passwordSchema.safeParse({
    currentPassword: formData.get("currentPassword"),
    newPassword: formData.get("newPassword"),
    confirm: formData.get("confirm"),
  });
  if (!parsed.success) return actionError(await firstIssueMessage(parsed.error.issues));
  const t = await getTranslations("account.actions");
  try {
    await getAuth().api.changePassword({
      body: {
        currentPassword: parsed.data.currentPassword,
        newPassword: parsed.data.newPassword,
        revokeOtherSessions: true,
      },
      headers: await headers(),
    });
  } catch {
    return actionError(t("passwordFailed"));
  }
  await writeAudit(getDb(), {
    actorUserId: session.user.id,
    action: "account.password.change",
    targetType: "user",
    targetId: session.user.id,
  });
  revalidatePath("/account");
  return actionOk(t("passwordChanged"));
}

/** Revoke one of the current user's other sessions (looked up by id; tokens never leave the server). */
export async function revokeSessionAction(_prev: ActionState, formData: FormData): Promise<ActionState> {
  const session = await requireSession();
  const id = z.string().min(1).max(100).safeParse(formData.get("sessionId"));
  if (!id.success) return actionError(await firstIssueMessage([]));
  const t = await getTranslations("account.actions");
  if (id.data === session.session.id) return actionError(t("currentSession"));
  const db = getDb();
  const [row] = await db
    .select({ token: sessionTable.token })
    .from(sessionTable)
    .where(and(eq(sessionTable.id, id.data), eq(sessionTable.userId, session.user.id)))
    .limit(1);
  if (!row) return actionError(t("sessionNotFound"));
  await getAuth().api.revokeSession({ body: { token: row.token }, headers: await headers() });
  await writeAudit(db, {
    actorUserId: session.user.id,
    action: "account.session.revoke",
    targetType: "session",
    targetId: id.data,
  });
  revalidatePath("/account");
  return actionOk(t("sessionClosed"));
}

/** Revoke every session except the current one. */
export async function revokeOtherSessionsAction(): Promise<ActionState> {
  const session = await requireSession();
  await getAuth().api.revokeOtherSessions({ headers: await headers() });
  await writeAudit(getDb(), {
    actorUserId: session.user.id,
    action: "account.session.revoke",
    targetType: "user",
    targetId: session.user.id,
    meta: { scope: "others" },
  });
  revalidatePath("/account");
  return actionOk((await getTranslations("account.actions"))("othersClosed"));
}

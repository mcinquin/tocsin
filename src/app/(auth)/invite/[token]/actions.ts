"use server";

import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { getTranslations } from "next-intl/server";
import { z } from "zod";
import { actionError, type ActionState } from "@/components/app-shell/action-state";
import { firstIssueMessage } from "@/i18n/validation";
import { acceptAccountInvitation, InvitationError } from "@/lib/auth/invitations";
import { logServerEvent } from "@/lib/auth/log";
import { getAuth } from "@/lib/auth/server";
import { getDb } from "@/lib/db/client";

// Issue messages are `errors.validation` keys.
const acceptSchema = z
  .object({
    name: z.string().trim().min(2, "nameTooShort").max(100, "nameTooLong"),
    password: z.string().min(12, "passwordTooShort").max(256, "passwordTooLong"),
    confirm: z.string(),
  })
  .refine((data) => data.password === data.confirm, { message: "passwordMismatch", path: ["confirm"] });

/**
 * Accept an account invitation: creates the local account atomically (see
 * `acceptAccountInvitation`), then signs the new user in (session cookie set by `nextCookies`).
 * Public action: the 256-bit single-use token is the authorization.
 */
export async function acceptInvitationAction(
  token: string,
  _prev: ActionState,
  formData: FormData,
): Promise<ActionState> {
  const parsed = acceptSchema.safeParse({
    name: formData.get("name"),
    password: formData.get("password"),
    confirm: formData.get("confirm"),
  });
  if (!parsed.success) return actionError(await firstIssueMessage(parsed.error.issues));
  const t = await getTranslations("invite.errors");

  const auth = getAuth();
  const passwordHash = await (await auth.$context).password.hash(parsed.data.password);
  let email: string;
  try {
    ({ email } = await acceptAccountInvitation(getDb(), { token, name: parsed.data.name, passwordHash }));
  } catch (error) {
    if (error instanceof InvitationError) {
      return actionError(t(error.code === "user_exists" ? "userExists" : "invalid"));
    }
    await logServerEvent("error", { err: error }, "invitation acceptance failed");
    return actionError(t("failed"));
  }

  try {
    await auth.api.signInEmail({ body: { email, password: parsed.data.password }, headers: await headers() });
  } catch (error) {
    await logServerEvent("warn", { err: error }, "sign-in after invitation failed");
    redirect("/login");
  }
  redirect("/");
}

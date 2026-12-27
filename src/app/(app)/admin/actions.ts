"use server";

import { revalidatePath } from "next/cache";
import { headers } from "next/headers";
import { eq } from "drizzle-orm";
import { getTranslations } from "next-intl/server";
import { z } from "zod";
import { actionError, actionOk, type ActionState } from "@/components/app-shell/action-state";
import { firstIssueMessage } from "@/i18n/validation";
import { writeAudit } from "@/lib/auth/audit";
import { requireAdmin } from "@/lib/auth/guards";
import { createAccountInvitation, InvitationError, revokeAccountInvitation } from "@/lib/auth/invitations";
import { getLdapConfig, testLdapConnection } from "@/lib/auth/ldap";
import { ldaptsConnector } from "@/lib/auth/ldap-client";
import { GLOBAL_ROLES, TEAM_ROLES } from "@/lib/auth/roles";
import { logServerEvent } from "@/lib/auth/log";
import { getAuth } from "@/lib/auth/server";
import { getDb } from "@/lib/db/client";
import { tryQueueInvitationEmail } from "@/lib/email/invitation";
import { ldapGroupMappings, organization } from "@/lib/db/schema";
import { getEnv } from "@/lib/env";

const userIdSchema = z.string().min(1).max(100);

/** Log a failed Better Auth admin call and return its (translated) user-facing message. */
function errorMessage(error: unknown, message: string): string {
  void logServerEvent("warn", { err: error }, message);
  return message;
}

/** Set a user's global role (admin | user). Admins cannot change their own role. */
export async function setUserRoleAction(_prev: ActionState, formData: FormData): Promise<ActionState> {
  const session = await requireAdmin();
  const t = await getTranslations("adminActions");
  const parsed = z
    .object({ userId: userIdSchema, role: z.enum(GLOBAL_ROLES) })
    .safeParse({ userId: formData.get("userId"), role: formData.get("role") });
  if (!parsed.success) return actionError(await firstIssueMessage([]));
  if (parsed.data.userId === session.user.id) return actionError(t("ownRole"));
  try {
    await getAuth().api.setRole({
      body: { userId: parsed.data.userId, role: parsed.data.role },
      headers: await headers(),
    });
  } catch (error) {
    return actionError(errorMessage(error, t("roleFailed")));
  }
  await writeAudit(getDb(), {
    actorUserId: session.user.id,
    action: "user.role.set",
    targetType: "user",
    targetId: parsed.data.userId,
    meta: { role: parsed.data.role },
  });
  revalidatePath("/admin");
  return actionOk(t("roleUpdated"));
}

/** Ban a user (revokes their sessions). */
export async function banUserAction(_prev: ActionState, formData: FormData): Promise<ActionState> {
  const session = await requireAdmin();
  const t = await getTranslations("adminActions");
  const parsed = z
    .object({ userId: userIdSchema, reason: z.string().trim().max(200).optional() })
    .safeParse({ userId: formData.get("userId"), reason: formData.get("reason") || undefined });
  if (!parsed.success) return actionError(await firstIssueMessage([]));
  if (parsed.data.userId === session.user.id) return actionError(t("ownBan"));
  try {
    await getAuth().api.banUser({
      body: { userId: parsed.data.userId, ...(parsed.data.reason ? { banReason: parsed.data.reason } : {}) },
      headers: await headers(),
    });
  } catch (error) {
    return actionError(errorMessage(error, t("banFailed")));
  }
  await writeAudit(getDb(), {
    actorUserId: session.user.id,
    action: "user.ban",
    targetType: "user",
    targetId: parsed.data.userId,
    meta: { reason: parsed.data.reason ?? null },
  });
  revalidatePath("/admin");
  return actionOk(t("banned"));
}

/** Lift a ban. */
export async function unbanUserAction(_prev: ActionState, formData: FormData): Promise<ActionState> {
  const session = await requireAdmin();
  const t = await getTranslations("adminActions");
  const userId = userIdSchema.safeParse(formData.get("userId"));
  if (!userId.success) return actionError(await firstIssueMessage([]));
  try {
    await getAuth().api.unbanUser({ body: { userId: userId.data }, headers: await headers() });
  } catch (error) {
    return actionError(errorMessage(error, t("unbanFailed")));
  }
  await writeAudit(getDb(), {
    actorUserId: session.user.id,
    action: "user.unban",
    targetType: "user",
    targetId: userId.data,
  });
  revalidatePath("/admin");
  return actionOk(t("unbanned"));
}

/** Revoke every session of a user. */
export async function revokeUserSessionsAction(_prev: ActionState, formData: FormData): Promise<ActionState> {
  const session = await requireAdmin();
  const t = await getTranslations("adminActions");
  const userId = userIdSchema.safeParse(formData.get("userId"));
  if (!userId.success) return actionError(await firstIssueMessage([]));
  try {
    await getAuth().api.revokeUserSessions({ body: { userId: userId.data }, headers: await headers() });
  } catch (error) {
    return actionError(errorMessage(error, t("sessionsFailed")));
  }
  await writeAudit(getDb(), {
    actorUserId: session.user.id,
    action: "user.sessions.revoke",
    targetType: "user",
    targetId: userId.data,
  });
  revalidatePath("/admin");
  return actionOk(t("sessionsRevoked"));
}

/** Create a local-account invitation, optionally attached to a team. */
export async function createInvitationAction(_prev: ActionState, formData: FormData): Promise<ActionState> {
  const session = await requireAdmin();
  const parsed = z
    .object({
      email: z.email("invalidEmail").max(254),
      organizationId: z.string().max(100).optional(),
      role: z.enum(TEAM_ROLES),
    })
    .safeParse({
      email: formData.get("email"),
      organizationId: formData.get("organizationId") || undefined,
      role: formData.get("role"),
    });
  if (!parsed.success) return actionError(await firstIssueMessage(parsed.error.issues));
  const t = await getTranslations();
  try {
    const invitation = await createAccountInvitation(getDb(), {
      email: parsed.data.email,
      organizationId: parsed.data.organizationId ?? null,
      role: parsed.data.role,
      invitedBy: session.user.id,
    });
    const isEmailed = await tryQueueInvitationEmail(getDb(), {
      invitationId: invitation.id,
      email: invitation.email,
      link: invitation.link,
      expiresAt: invitation.expiresAt,
      organizationId: parsed.data.organizationId ?? null,
      role: parsed.data.role,
      invitedBy: session.user.id,
    });
    revalidatePath("/admin/invitations");
    return actionOk(
      t(isEmailed ? "teamActions.invitationEmailed" : "teamActions.invitationCreated", { email: invitation.email }),
      { link: invitation.link },
    );
  } catch (error) {
    if (error instanceof InvitationError) return actionError(t(`errors.invitation.${error.code}`));
    throw error;
  }
}

/** Revoke a pending invitation. */
export async function revokeInvitationAction(_prev: ActionState, formData: FormData): Promise<ActionState> {
  const session = await requireAdmin();
  const id = z.uuid().safeParse(formData.get("invitationId"));
  if (!id.success) return actionError(await firstIssueMessage([]));
  const t = await getTranslations("teamActions");
  const isRevoked = await revokeAccountInvitation(getDb(), { id: id.data, actorUserId: session.user.id });
  revalidatePath("/admin/invitations");
  return isRevoked ? actionOk(t("invitationRevoked")) : actionError(t("invitationNotPending"));
}

// Issue messages are `errors.validation` keys.
const mappingSchema = z.object({
  group: z.string().trim().min(1, "ldapGroupRequired").max(500, "ldapGroupTooLong"),
  organizationId: z.string().min(1, "teamRequired").max(100),
  role: z.enum(TEAM_ROLES),
});

/** Create an LDAP group → team mapping. */
export async function createLdapMappingAction(_prev: ActionState, formData: FormData): Promise<ActionState> {
  const session = await requireAdmin();
  const parsed = mappingSchema.safeParse({
    group: formData.get("group"),
    organizationId: formData.get("organizationId"),
    role: formData.get("role"),
  });
  if (!parsed.success) return actionError(await firstIssueMessage(parsed.error.issues));
  const t = await getTranslations();
  const db = getDb();
  const [team] = await db
    .select({ id: organization.id })
    .from(organization)
    .where(eq(organization.id, parsed.data.organizationId))
    .limit(1);
  if (!team) return actionError(t("errors.invitation.team_not_found"));
  const [row] = await db
    .insert(ldapGroupMappings)
    .values(parsed.data)
    .onConflictDoNothing()
    .returning({ id: ldapGroupMappings.id });
  if (!row) return actionError(t("adminActions.mappingExists"));
  await writeAudit(db, {
    actorUserId: session.user.id,
    action: "ldap.mapping.create",
    targetType: "ldap_group_mapping",
    targetId: row.id,
    meta: parsed.data,
  });
  revalidatePath("/admin/ldap");
  return actionOk(t("adminActions.mappingAdded"));
}

/** Change the role granted by a mapping. */
export async function updateLdapMappingAction(_prev: ActionState, formData: FormData): Promise<ActionState> {
  const session = await requireAdmin();
  const parsed = z
    .object({ id: z.uuid(), role: z.enum(TEAM_ROLES) })
    .safeParse({ id: formData.get("id"), role: formData.get("role") });
  if (!parsed.success) return actionError(await firstIssueMessage([]));
  const t = await getTranslations("adminActions");
  const db = getDb();
  const [row] = await db
    .update(ldapGroupMappings)
    .set({ role: parsed.data.role })
    .where(eq(ldapGroupMappings.id, parsed.data.id))
    .returning({ id: ldapGroupMappings.id });
  if (!row) return actionError(t("mappingNotFound"));
  await writeAudit(db, {
    actorUserId: session.user.id,
    action: "ldap.mapping.update",
    targetType: "ldap_group_mapping",
    targetId: row.id,
    meta: { role: parsed.data.role },
  });
  revalidatePath("/admin/ldap");
  return actionOk(t("roleUpdated"));
}

/** Delete a mapping (memberships are removed at each user's next LDAP sign-in). */
export async function deleteLdapMappingAction(_prev: ActionState, formData: FormData): Promise<ActionState> {
  const session = await requireAdmin();
  const id = z.uuid().safeParse(formData.get("id"));
  if (!id.success) return actionError(await firstIssueMessage([]));
  const t = await getTranslations("adminActions");
  const db = getDb();
  const [row] = await db
    .delete(ldapGroupMappings)
    .where(eq(ldapGroupMappings.id, id.data))
    .returning({ id: ldapGroupMappings.id, group: ldapGroupMappings.group });
  if (!row) return actionError(t("mappingNotFound"));
  await writeAudit(db, {
    actorUserId: session.user.id,
    action: "ldap.mapping.delete",
    targetType: "ldap_group_mapping",
    targetId: row.id,
    meta: { group: row.group },
  });
  revalidatePath("/admin/ldap");
  return actionOk(t("mappingDeleted"));
}

/** Test the LDAP connection (service bind + optional user lookup without password). */
export async function testLdapAction(_prev: ActionState, formData: FormData): Promise<ActionState> {
  const session = await requireAdmin();
  const t = await getTranslations("adminActions.ldapTest");
  const config = getLdapConfig(getEnv());
  if (!config) return actionError(t("notConfigured"));
  const username = z
    .string()
    .trim()
    .max(256)
    .optional()
    .safeParse(formData.get("username") || undefined);
  if (!username.success) return actionError(t("invalidUsername"));
  const result = await testLdapConnection(config, ldaptsConnector, username.data);
  await writeAudit(getDb(), {
    actorUserId: session.user.id,
    action: "ldap.test",
    meta: { ok: result.ok, username: username.data ?? null },
  });
  if (!result.ok) return actionError(result.error ? t("failed", { error: result.error }) : t("failedUnknown"));
  const message = t(`outcomes.${result.outcome}`);
  if (!result.user) return actionOk(message);
  return actionOk(message, { dn: result.user.dn, email: result.user.email, groups: result.user.groups.join("\n") });
}

"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { and, eq } from "drizzle-orm";
import { getTranslations } from "next-intl/server";
import { z } from "zod";
import { actionError, actionOk, type ActionState } from "@/components/app-shell/action-state";
import { firstIssueMessage } from "@/i18n/validation";
import { requireSession, requireTeamRole } from "@/lib/auth/guards";
import { createAccountInvitation, InvitationError, revokeAccountInvitation } from "@/lib/auth/invitations";
import { TEAM_ROLES, type TeamRole } from "@/lib/auth/roles";
import { addTeamMemberByEmail, createTeam, removeTeamMember, TeamError, updateTeamMemberRole } from "@/lib/auth/teams";
import { getDb } from "@/lib/db/client";
import { tryQueueInvitationEmail } from "@/lib/email/invitation";
import { accountInvitations } from "@/lib/db/schema";

const idSchema = z.string().min(1).max(100);
const roleSchema = z.enum(TEAM_ROLES);
// Issue messages are `errors.validation` keys.
const teamNameSchema = z.string().trim().min(2, "teamNameTooShort").max(80, "teamNameTooLong");
const emailSchema = z.email("invalidEmail").max(254);

async function handleError(error: unknown): Promise<ActionState> {
  const t = await getTranslations("errors");
  if (error instanceof TeamError) return actionError(t(`team.${error.code}`));
  if (error instanceof InvitationError) return actionError(t(`invitation.${error.code}`));
  throw error;
}

/** Create a team owned by the current user, then open it. */
export async function createTeamAction(_prev: ActionState, formData: FormData): Promise<ActionState> {
  const session = await requireSession();
  const name = teamNameSchema.safeParse(formData.get("name"));
  if (!name.success) return actionError(await firstIssueMessage(name.error.issues));
  const teamId = await createTeam(getDb(), { name: name.data, userId: session.user.id });
  revalidatePath("/teams");
  redirect(`/teams/${teamId}`);
}

/** Add an existing user to the team (team admin+ or global admin). */
export async function addMemberAction(rawTeamId: string, _prev: ActionState, formData: FormData): Promise<ActionState> {
  const teamId = idSchema.parse(rawTeamId);
  const { session, membership } = await requireTeamRole(teamId, "admin", { allowGlobalAdmin: true });
  const parsed = z
    .object({ email: emailSchema, role: roleSchema })
    .safeParse({ email: formData.get("email"), role: formData.get("role") });
  if (!parsed.success) return actionError(await firstIssueMessage(parsed.error.issues));
  try {
    await addTeamMemberByEmail(getDb(), {
      teamId,
      email: parsed.data.email,
      role: parsed.data.role,
      actorUserId: session.user.id,
      actorRole: membership.role,
    });
  } catch (error) {
    return handleError(error);
  }
  revalidatePath(`/teams/${teamId}`);
  return actionOk((await getTranslations("teamActions"))("memberAdded"));
}

/** Change a member's role. */
export async function updateMemberRoleAction(
  rawTeamId: string,
  _prev: ActionState,
  formData: FormData,
): Promise<ActionState> {
  const teamId = idSchema.parse(rawTeamId);
  const { session, membership } = await requireTeamRole(teamId, "admin", { allowGlobalAdmin: true });
  const parsed = z
    .object({ memberId: idSchema, role: roleSchema })
    .safeParse({ memberId: formData.get("memberId"), role: formData.get("role") });
  if (!parsed.success) return actionError(await firstIssueMessage([]));
  try {
    await updateTeamMemberRole(getDb(), {
      teamId,
      memberId: parsed.data.memberId,
      role: parsed.data.role,
      actorUserId: session.user.id,
      actorRole: membership.role,
    });
  } catch (error) {
    return handleError(error);
  }
  revalidatePath(`/teams/${teamId}`);
  return actionOk((await getTranslations("teamActions"))("roleUpdated"));
}

/** Remove a member, or leave the team when the member is the current user. */
export async function removeMemberAction(
  rawTeamId: string,
  _prev: ActionState,
  formData: FormData,
): Promise<ActionState> {
  const teamId = idSchema.parse(rawTeamId);
  const { session, membership } = await requireTeamRole(teamId, "viewer", { allowGlobalAdmin: true });
  const memberId = idSchema.safeParse(formData.get("memberId"));
  if (!memberId.success) return actionError(await firstIssueMessage([]));
  try {
    await removeTeamMember(getDb(), {
      teamId,
      memberId: memberId.data,
      actorUserId: session.user.id,
      actorRole: membership.role,
    });
  } catch (error) {
    return handleError(error);
  }
  revalidatePath(`/teams/${teamId}`);
  revalidatePath("/teams");
  if (memberId.data === membership.memberId) redirect("/teams");
  return actionOk((await getTranslations("teamActions"))("memberRemoved"));
}

/** Create a local-account invitation for this team; the link is returned once for copying. */
export async function createTeamInvitationAction(
  rawTeamId: string,
  _prev: ActionState,
  formData: FormData,
): Promise<ActionState> {
  const teamId = idSchema.parse(rawTeamId);
  const { session, membership } = await requireTeamRole(teamId, "admin", { allowGlobalAdmin: true });
  const parsed = z
    .object({ email: emailSchema, role: roleSchema })
    .safeParse({ email: formData.get("email"), role: formData.get("role") });
  if (!parsed.success) return actionError(await firstIssueMessage(parsed.error.issues));
  const role: TeamRole = parsed.data.role;
  const t = await getTranslations();
  if (role === "owner" && membership.role !== "owner") return actionError(t("errors.team.forbidden"));
  try {
    const invitation = await createAccountInvitation(getDb(), {
      email: parsed.data.email,
      organizationId: teamId,
      role,
      invitedBy: session.user.id,
    });
    const isEmailed = await tryQueueInvitationEmail(getDb(), {
      invitationId: invitation.id,
      email: invitation.email,
      link: invitation.link,
      expiresAt: invitation.expiresAt,
      organizationId: teamId,
      role,
      invitedBy: session.user.id,
    });
    revalidatePath(`/teams/${teamId}`);
    return actionOk(
      t(isEmailed ? "teamActions.invitationEmailed" : "teamActions.invitationCreated", { email: invitation.email }),
      { link: invitation.link },
    );
  } catch (error) {
    return handleError(error);
  }
}

/** Revoke a pending invitation of this team. */
export async function revokeTeamInvitationAction(
  rawTeamId: string,
  _prev: ActionState,
  formData: FormData,
): Promise<ActionState> {
  const teamId = idSchema.parse(rawTeamId);
  const { session } = await requireTeamRole(teamId, "admin", { allowGlobalAdmin: true });
  const id = z.uuid().safeParse(formData.get("invitationId"));
  if (!id.success) return actionError(await firstIssueMessage([]));
  const t = await getTranslations("teamActions");
  const db = getDb();
  const [invitation] = await db
    .select({ id: accountInvitations.id })
    .from(accountInvitations)
    .where(and(eq(accountInvitations.id, id.data), eq(accountInvitations.organizationId, teamId)))
    .limit(1);
  if (!invitation) return actionError(t("invitationNotFound"));
  const isRevoked = await revokeAccountInvitation(db, { id: invitation.id, actorUserId: session.user.id });
  revalidatePath(`/teams/${teamId}`);
  return isRevoked ? actionOk(t("invitationRevoked")) : actionError(t("invitationNotPending"));
}

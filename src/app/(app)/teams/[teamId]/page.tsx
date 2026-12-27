import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { ArrowLeftIcon } from "lucide-react";
import { getLocale, getTranslations } from "next-intl/server";
import { teamDisplayName, userDisplayName } from "@/i18n/names";
import { ActionForm, SubmitButton } from "@/components/app-shell/forms";
import { InvitationForm } from "@/components/app-shell/invitation-form";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { requireTeamRole } from "@/lib/auth/guards";
import { listAccountInvitations } from "@/lib/auth/invitations";
import { hasTeamRole, TEAM_ROLES, type TeamRole } from "@/lib/auth/roles";
import { getTeamDetails } from "@/lib/auth/teams";
import { getDb } from "@/lib/db/client";
import { formatDate } from "@/lib/format";
import {
  addMemberAction,
  createTeamInvitationAction,
  removeMemberAction,
  revokeTeamInvitationAction,
  updateMemberRoleAction,
} from "../actions";

export async function generateMetadata(): Promise<Metadata> {
  return { title: (await getTranslations("team"))("metaTitle") };
}

/** Roles the actor may grant: only an owner makes owners. */
function grantableRoles(actorRole: TeamRole): TeamRole[] {
  return TEAM_ROLES.filter((role) => role !== "owner" || actorRole === "owner");
}

/** Team members, roles and invitations. */
export default async function TeamPage({ params }: { params: Promise<{ teamId: string }> }) {
  const { teamId } = await params;
  const { session, membership } = await requireTeamRole(teamId, "viewer", { allowGlobalAdmin: true });
  const [t, tl, tn, locale] = await Promise.all([
    getTranslations("team"),
    getTranslations("labels"),
    getTranslations("names"),
    getLocale(),
  ]);
  const db = getDb();
  const team = await getTeamDetails(db, teamId);
  if (!team) notFound();

  const canManage = hasTeamRole(membership.role, "admin");
  const options = grantableRoles(membership.role).map((role) => ({ value: role, label: tl(`teamRole.${role}`) }));
  const invitations = canManage
    ? (await listAccountInvitations(db, { organizationId: teamId })).filter((i) => i.status === "pending")
    : [];

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <Link
          href="/teams"
          className="inline-flex w-fit items-center gap-1 text-sm text-muted-foreground hover:text-foreground"
        >
          <ArrowLeftIcon className="size-4" aria-hidden="true" /> {t("back")}
        </Link>
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="text-2xl font-semibold break-all">{teamDisplayName(tn, team)}</h1>
          {team.isPersonal && <Badge variant="outline">{t("personal")}</Badge>}
          <Badge variant="secondary">{t("yourRole", { role: tl(`teamRole.${membership.role}`) })}</Badge>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("members.title")}</CardTitle>
          <CardDescription>{t("members.description")}</CardDescription>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("members.user")}</TableHead>
                <TableHead>{t("members.role")}</TableHead>
                <TableHead className="text-right">{t("members.actions")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {team.members.map((m) => {
                const isSelf = m.userId === session.user.id;
                const canEditThis = canManage && (m.role !== "owner" || membership.role === "owner");
                return (
                  <TableRow key={m.memberId}>
                    <TableCell className="max-w-56 xl:max-w-md">
                      <div className="truncate font-medium">
                        {userDisplayName(tn, m.name)}{" "}
                        {isSelf && <span className="text-muted-foreground">{t("members.you")}</span>}
                      </div>
                      <div className="truncate text-xs text-muted-foreground">{m.email}</div>
                      {m.source === "ldap" && (
                        <Badge variant="outline" className="mt-1">
                          LDAP
                        </Badge>
                      )}
                    </TableCell>
                    <TableCell>
                      {canEditThis ? (
                        <ActionForm
                          action={updateMemberRoleAction.bind(null, teamId)}
                          className="flex flex-col gap-1 sm:flex-row sm:items-center"
                          messageClassName="text-xs"
                        >
                          <input type="hidden" name="memberId" value={m.memberId} />
                          <NativeSelect
                            name="role"
                            defaultValue={m.role}
                            aria-label={t("members.roleOf", { name: userDisplayName(tn, m.name) })}
                            className="min-w-36"
                          >
                            {options.map((o) => (
                              <NativeSelectOption key={o.value} value={o.value}>
                                {o.label}
                              </NativeSelectOption>
                            ))}
                          </NativeSelect>
                          <SubmitButton variant="outline" size="sm">
                            {t("members.apply")}
                          </SubmitButton>
                        </ActionForm>
                      ) : (
                        <Badge variant="secondary">{tl(`teamRole.${m.role}`)}</Badge>
                      )}
                    </TableCell>
                    <TableCell className="text-right">
                      {(canEditThis || isSelf) && (
                        <ActionForm action={removeMemberAction.bind(null, teamId)} messageClassName="text-xs">
                          <input type="hidden" name="memberId" value={m.memberId} />
                          <SubmitButton variant="destructive" size="sm">
                            {t(isSelf ? "members.leave" : "members.remove")}
                          </SubmitButton>
                        </ActionForm>
                      )}
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      {canManage && (
        <div className="grid gap-6 md:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle>{t("add.title")}</CardTitle>
              <CardDescription>{t("add.description")}</CardDescription>
            </CardHeader>
            <CardContent>
              <ActionForm action={addMemberAction.bind(null, teamId)} className="flex flex-col gap-3">
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="member-email">{t("add.email")}</Label>
                  <Input id="member-email" name="email" type="email" autoComplete="off" required />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="member-role">{t("members.role")}</Label>
                  <NativeSelect id="member-role" name="role" defaultValue="member">
                    {options.map((o) => (
                      <NativeSelectOption key={o.value} value={o.value}>
                        {o.label}
                      </NativeSelectOption>
                    ))}
                  </NativeSelect>
                </div>
                <SubmitButton pendingLabel={t("add.pending")}>{t("add.submit")}</SubmitButton>
              </ActionForm>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>{t("invite.title")}</CardTitle>
              <CardDescription>{t("invite.description")}</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-4">
              <InvitationForm action={createTeamInvitationAction.bind(null, teamId)} roleOptions={options} />
              {invitations.length > 0 && (
                <div className="flex flex-col gap-2">
                  <h3 className="text-sm font-medium">{t("invite.pending")}</h3>
                  <ul className="flex flex-col gap-2">
                    {invitations.map((invitation) => (
                      <li
                        key={invitation.id}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border p-2"
                      >
                        <div className="min-w-0">
                          <div className="truncate text-sm">{invitation.email}</div>
                          <div className="text-xs text-muted-foreground">
                            {tl(`teamRole.${invitation.role}`)} ·{" "}
                            {t("invite.expires", { date: formatDate(invitation.expiresAt, locale) })}
                          </div>
                        </div>
                        <ActionForm action={revokeTeamInvitationAction.bind(null, teamId)} messageClassName="text-xs">
                          <input type="hidden" name="invitationId" value={invitation.id} />
                          <SubmitButton variant="destructive" size="sm">
                            {t("invite.revoke")}
                          </SubmitButton>
                        </ActionForm>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}

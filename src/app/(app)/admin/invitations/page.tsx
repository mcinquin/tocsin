import type { Metadata } from "next";
import { getLocale, getTranslations } from "next-intl/server";
import { teamDisplayName, userDisplayName } from "@/i18n/names";
import { ActionForm, SubmitButton } from "@/components/app-shell/forms";
import { InvitationForm } from "@/components/app-shell/invitation-form";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { requireAdmin } from "@/lib/auth/guards";
import { listAccountInvitations, type InvitationStatus } from "@/lib/auth/invitations";
import { TEAM_ROLES } from "@/lib/auth/roles";
import { listAllTeams } from "@/lib/auth/teams";
import { getDb } from "@/lib/db/client";
import { formatDate } from "@/lib/format";
import { createInvitationAction, revokeInvitationAction } from "../actions";

export async function generateMetadata(): Promise<Metadata> {
  return { title: (await getTranslations("admin.nav"))("invitations") };
}

const STATUS_VARIANTS: Record<InvitationStatus, "default" | "secondary" | "outline" | "destructive"> = {
  pending: "default",
  used: "secondary",
  revoked: "destructive",
  expired: "outline",
};

/** Local-account invitations: create, copy link, revoke. */
export default async function AdminInvitationsPage() {
  await requireAdmin();
  const db = getDb();
  const [invitations, teams, t, tRole, tn, locale] = await Promise.all([
    listAccountInvitations(db),
    listAllTeams(db),
    getTranslations("admin.invitations"),
    getTranslations("labels.teamRole"),
    getTranslations("names"),
    getLocale(),
  ]);
  const teamOptions = teams.filter((team) => !team.isPersonal).map((team) => ({ value: team.id, label: team.name }));
  const roleOptions = TEAM_ROLES.map((role) => ({ value: role, label: tRole(role) }));

  return (
    <div className="grid gap-6 lg:grid-cols-[22rem_1fr]">
      <Card className="h-fit">
        <CardHeader>
          <CardTitle>{t("newTitle")}</CardTitle>
          <CardDescription>{t("newDescription")}</CardDescription>
        </CardHeader>
        <CardContent>
          <InvitationForm action={createInvitationAction} roleOptions={roleOptions} teamOptions={teamOptions} />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("recentTitle")}</CardTitle>
        </CardHeader>
        <CardContent>
          {invitations.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("empty")}</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("columns.email")}</TableHead>
                  <TableHead>{t("columns.team")}</TableHead>
                  <TableHead>{t("columns.status")}</TableHead>
                  <TableHead className="text-right">{t("columns.actions")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {invitations.map((invitation) => (
                  <TableRow key={invitation.id}>
                    <TableCell className="max-w-56 xl:max-w-md">
                      <div className="truncate">{invitation.email}</div>
                      <div className="text-xs text-muted-foreground">
                        {t("byExpires", {
                          name: invitation.invitedByName ? userDisplayName(tn, invitation.invitedByName) : "—",
                          date: formatDate(invitation.expiresAt, locale),
                        })}
                      </div>
                    </TableCell>
                    <TableCell>
                      {invitation.teamName
                        ? teamDisplayName(tn, { name: invitation.teamName, isPersonal: invitation.isPersonalTeam })
                        : "—"}
                      {invitation.teamName && (
                        <div className="text-xs text-muted-foreground">{tRole(invitation.role)}</div>
                      )}
                    </TableCell>
                    <TableCell>
                      <Badge variant={STATUS_VARIANTS[invitation.status]}>{t(`status.${invitation.status}`)}</Badge>
                    </TableCell>
                    <TableCell className="text-right">
                      {invitation.status === "pending" && (
                        <ActionForm action={revokeInvitationAction} messageClassName="text-xs">
                          <input type="hidden" name="invitationId" value={invitation.id} />
                          <SubmitButton variant="destructive" size="sm">
                            {t("revoke")}
                          </SubmitButton>
                        </ActionForm>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
          <p className="mt-3 text-xs text-muted-foreground">{t("linkNotice")}</p>
        </CardContent>
      </Card>
    </div>
  );
}

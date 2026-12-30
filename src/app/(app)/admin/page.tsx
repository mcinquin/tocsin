import type { Metadata } from "next";
import { getTranslations } from "next-intl/server";
import { userDisplayName } from "@/i18n/names";
import { ActionForm, SubmitButton } from "@/components/app-shell/forms";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { listUsersForAdmin } from "@/lib/auth/admin-queries";
import { requireAdmin } from "@/lib/auth/guards";
import { GLOBAL_ROLES, isGlobalAdmin } from "@/lib/auth/roles";
import { getDb } from "@/lib/db/client";
import { banUserAction, revokeUserSessionsAction, setUserRoleAction, unbanUserAction } from "./actions";

const PROVIDER_LABELS: Record<string, string> = { credential: "Local", ldap: "LDAP" };

export async function generateMetadata(): Promise<Metadata> {
  return { title: (await getTranslations("admin.nav"))("users") };
}

/** Users: global role, bans, session revocation. */
export default async function AdminUsersPage() {
  const session = await requireAdmin();
  const users = await listUsersForAdmin(getDb());
  const t = await getTranslations("admin.users");
  const tRole = await getTranslations("labels.globalRole");
  const tn = await getTranslations("names");

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("title")}</CardTitle>
        <CardDescription>{t("description", { count: users.length })}</CardDescription>
      </CardHeader>
      <CardContent>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t("columns.user")}</TableHead>
              <TableHead>{t("columns.globalRole")}</TableHead>
              <TableHead>{t("columns.sessions")}</TableHead>
              <TableHead className="text-right">{t("columns.actions")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {users.map((u) => {
              const isSelf = u.id === session.user.id;
              const name = userDisplayName(tn, u.name);
              return (
                <TableRow key={u.id}>
                  <TableCell className="max-w-64 align-top xl:max-w-md">
                    <div className="truncate font-medium">{name}</div>
                    <div className="truncate text-xs text-muted-foreground">{u.email}</div>
                    <div className="mt-1 flex flex-wrap gap-1">
                      {u.providers.map((p) => (
                        <Badge key={p} variant="outline">
                          {PROVIDER_LABELS[p] ?? p}
                        </Badge>
                      ))}
                      {u.banned && (
                        <Badge variant="destructive">
                          {u.banReason ? t("bannedWithReason", { reason: u.banReason }) : t("banned")}
                        </Badge>
                      )}
                    </div>
                  </TableCell>
                  <TableCell className="align-top">
                    {isSelf ? (
                      <Badge variant="secondary">{t("adminSelf")}</Badge>
                    ) : (
                      <ActionForm
                        action={setUserRoleAction}
                        className="flex flex-col gap-1 sm:flex-row"
                        messageClassName="text-xs"
                      >
                        <input type="hidden" name="userId" value={u.id} />
                        <NativeSelect
                          name="role"
                          defaultValue={isGlobalAdmin(u.role) ? "admin" : "user"}
                          aria-label={t("roleOf", { name })}
                          className="min-w-36"
                        >
                          {GLOBAL_ROLES.map((role) => (
                            <NativeSelectOption key={role} value={role}>
                              {tRole(role)}
                            </NativeSelectOption>
                          ))}
                        </NativeSelect>
                        <SubmitButton variant="outline" size="sm">
                          {t("apply")}
                        </SubmitButton>
                      </ActionForm>
                    )}
                  </TableCell>
                  <TableCell className="align-top">{u.activeSessions}</TableCell>
                  <TableCell className="align-top">
                    {!isSelf && (
                      <div className="flex flex-col items-end gap-2">
                        <ActionForm action={revokeUserSessionsAction} messageClassName="text-xs">
                          <input type="hidden" name="userId" value={u.id} />
                          <SubmitButton variant="outline" size="sm" disabled={u.activeSessions === 0}>
                            {t("revokeSessions")}
                          </SubmitButton>
                        </ActionForm>
                        {u.banned ? (
                          <ActionForm action={unbanUserAction} messageClassName="text-xs">
                            <input type="hidden" name="userId" value={u.id} />
                            <SubmitButton variant="outline" size="sm">
                              {t("unban")}
                            </SubmitButton>
                          </ActionForm>
                        ) : (
                          <ActionForm
                            action={banUserAction}
                            className="flex flex-col items-end gap-1 sm:flex-row"
                            messageClassName="text-xs"
                          >
                            <input type="hidden" name="userId" value={u.id} />
                            <Input
                              name="reason"
                              placeholder={t("reasonPlaceholder")}
                              maxLength={200}
                              className="w-40"
                              aria-label={t("reasonOf", { name })}
                            />
                            <SubmitButton variant="destructive" size="sm">
                              {t("ban")}
                            </SubmitButton>
                          </ActionForm>
                        )}
                      </div>
                    )}
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  );
}

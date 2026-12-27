import type { Metadata } from "next";
import { useTranslations } from "next-intl";
import { getTranslations } from "next-intl/server";
import { ActionForm, SubmitButton } from "@/components/app-shell/forms";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { listLdapMappings } from "@/lib/auth/admin-queries";
import { requireAdmin } from "@/lib/auth/guards";
import { getLdapConfig } from "@/lib/auth/ldap";
import { TEAM_ROLES } from "@/lib/auth/roles";
import { listAllTeams } from "@/lib/auth/teams";
import { getDb } from "@/lib/db/client";
import { getEnv } from "@/lib/env";
import { createLdapMappingAction, deleteLdapMappingAction, testLdapAction, updateLdapMappingAction } from "../actions";
import { LdapTestForm } from "./ldap-test-form";

export async function generateMetadata(): Promise<Metadata> {
  return { title: (await getTranslations("admin.nav"))("ldap") };
}

function RoleSelect({
  id,
  name,
  defaultValue,
  label,
}: {
  id?: string;
  name: string;
  defaultValue: string;
  label?: string;
}) {
  const t = useTranslations("labels.teamRole");
  return (
    <NativeSelect id={id} name={name} defaultValue={defaultValue} aria-label={label} className="min-w-36">
      {TEAM_ROLES.map((role) => (
        <NativeSelectOption key={role} value={role}>
          {t(role)}
        </NativeSelectOption>
      ))}
    </NativeSelect>
  );
}

/** LDAP group → team mappings and connection test. */
export default async function AdminLdapPage() {
  await requireAdmin();
  const db = getDb();
  const config = getLdapConfig(getEnv());
  const [mappings, teams] = await Promise.all([listLdapMappings(db), listAllTeams(db)]);
  const sharedTeams = teams.filter((team) => !team.isPersonal);
  const t = await getTranslations("admin.ldap");

  return (
    <div className="flex flex-col gap-6">
      {!config && (
        <Alert>
          <AlertTitle>{t("notConfigured")}</AlertTitle>
          <AlertDescription>{t("notConfiguredHint")}</AlertDescription>
        </Alert>
      )}

      <div className="grid gap-6 lg:grid-cols-[1fr_22rem]">
        <Card>
          <CardHeader>
            <CardTitle>{t("mappingsTitle")}</CardTitle>
            <CardDescription>{t("mappingsDescription")}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            {mappings.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t("empty")}</p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("columns.group")}</TableHead>
                    <TableHead>{t("columns.team")}</TableHead>
                    <TableHead>{t("columns.role")}</TableHead>
                    <TableHead className="text-right">{t("columns.actions")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {mappings.map((mapping) => (
                    <TableRow key={mapping.id}>
                      <TableCell className="max-w-64 font-mono text-xs break-all whitespace-normal xl:max-w-xl">
                        {mapping.group}
                      </TableCell>
                      <TableCell>{mapping.teamName}</TableCell>
                      <TableCell>
                        <ActionForm
                          action={updateLdapMappingAction}
                          className="flex flex-col gap-1 sm:flex-row"
                          messageClassName="text-xs"
                        >
                          <input type="hidden" name="id" value={mapping.id} />
                          <RoleSelect
                            name="role"
                            defaultValue={mapping.role}
                            label={t("roleFor", { group: mapping.group })}
                          />
                          <SubmitButton variant="outline" size="sm">
                            {t("apply")}
                          </SubmitButton>
                        </ActionForm>
                      </TableCell>
                      <TableCell className="text-right">
                        <ActionForm action={deleteLdapMappingAction} messageClassName="text-xs">
                          <input type="hidden" name="id" value={mapping.id} />
                          <SubmitButton variant="destructive" size="sm">
                            {t("delete")}
                          </SubmitButton>
                        </ActionForm>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}

            <ActionForm action={createLdapMappingAction} className="grid gap-3 rounded-lg border p-3 sm:grid-cols-2">
              <div className="flex flex-col gap-1.5 sm:col-span-2">
                <Label htmlFor="mapping-group">{t("groupLabel")}</Label>
                <Input
                  id="mapping-group"
                  name="group"
                  placeholder="cn=devs,ou=groups,dc=example,dc=org"
                  maxLength={500}
                  required
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="mapping-team">{t("columns.team")}</Label>
                <NativeSelect id="mapping-team" name="organizationId" required defaultValue="">
                  <NativeSelectOption value="" disabled>
                    {t("choose")}
                  </NativeSelectOption>
                  {sharedTeams.map((team) => (
                    <NativeSelectOption key={team.id} value={team.id}>
                      {team.name}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="mapping-role">{t("columns.role")}</Label>
                <RoleSelect id="mapping-role" name="role" defaultValue="member" />
              </div>
              <SubmitButton className="sm:col-span-2" pendingLabel={t("adding")}>
                {t("add")}
              </SubmitButton>
            </ActionForm>
          </CardContent>
        </Card>

        <Card className="h-fit">
          <CardHeader>
            <CardTitle>{t("testTitle")}</CardTitle>
            <CardDescription>{config ? t("server", { url: config.url }) : t("notConfigured")}</CardDescription>
          </CardHeader>
          <CardContent>
            <LdapTestForm action={testLdapAction} />
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

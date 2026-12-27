import type { Metadata } from "next";
import Link from "next/link";
import { UsersIcon } from "lucide-react";
import { getTranslations } from "next-intl/server";
import { teamDisplayName } from "@/i18n/names";
import { ActionForm, SubmitButton } from "@/components/app-shell/forms";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { getUserTeams, requireSession } from "@/lib/auth/guards";
import { createTeamAction } from "./actions";

export async function generateMetadata(): Promise<Metadata> {
  return { title: (await getTranslations("nav"))("teams") };
}

/** The current user's teams and team creation. */
export default async function TeamsPage() {
  const session = await requireSession();
  const [t, tl, tn] = await Promise.all([
    getTranslations("teams"),
    getTranslations("labels"),
    getTranslations("names"),
  ]);
  const teams = await getUserTeams(session.user.id);

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-2xl font-semibold">{t("title")}</h1>
        <p className="text-sm text-muted-foreground">{t("intro")}</p>
      </div>

      <div className="grid gap-6 lg:grid-cols-[1fr_20rem]">
        <ul className="grid gap-3 sm:grid-cols-2 2xl:grid-cols-3">
          {teams.map((team) => (
            <li key={team.id}>
              <Link
                href={`/teams/${team.id}`}
                className="block h-full rounded-xl focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none"
              >
                <Card className="h-full transition-colors hover:bg-muted/50">
                  <CardHeader>
                    <CardTitle className="flex items-center gap-2">
                      <UsersIcon className="size-4 text-muted-foreground" aria-hidden="true" />
                      <span className="truncate">{teamDisplayName(tn, team)}</span>
                    </CardTitle>
                    <CardDescription className="flex flex-wrap items-center gap-1.5">
                      <Badge variant="secondary">{tl(`teamRole.${team.role}`)}</Badge>
                      {team.isPersonal && <Badge variant="outline">{t("personal")}</Badge>}
                      {team.source === "ldap" && <Badge variant="outline">LDAP</Badge>}
                      <span>{t("members", { count: team.memberCount })}</span>
                    </CardDescription>
                  </CardHeader>
                </Card>
              </Link>
            </li>
          ))}
        </ul>

        <Card className="h-fit">
          <CardHeader>
            <CardTitle>{t("new.title")}</CardTitle>
            <CardDescription>{t("new.description")}</CardDescription>
          </CardHeader>
          <CardContent>
            <ActionForm action={createTeamAction} className="flex flex-col gap-3">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="team-name">{t("new.name")}</Label>
                <Input id="team-name" name="name" minLength={2} maxLength={80} required />
              </div>
              <SubmitButton pendingLabel={t("new.pending")}>{t("new.submit")}</SubmitButton>
            </ActionForm>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

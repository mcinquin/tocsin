import type { Metadata } from "next";
import Link from "next/link";
import { BellOffIcon, FolderKanbanIcon } from "lucide-react";
import { useLocale, useTranslations } from "next-intl";
import { getTranslations } from "next-intl/server";
import { teamDisplayName } from "@/i18n/names";
import { ActionForm, SubmitButton } from "@/components/app-shell/forms";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { requireSession } from "@/lib/auth/guards";
import { getDb } from "@/lib/db/client";
import { formatNumber } from "@/lib/format";
import { listProjectsForUser, listTeamsForProjectCreation, type ProjectListItem } from "@/lib/queries/projects";
import { createProjectAction } from "./actions";

export async function generateMetadata(): Promise<Metadata> {
  return { title: (await getTranslations("nav"))("projects") };
}

function ProjectCard({ project }: { project: ProjectListItem }) {
  const t = useTranslations("projects");
  const tl = useTranslations("labels");
  const tn = useTranslations("names");
  const locale = useLocale();
  return (
    <Link
      href={`/projects/${project.id}`}
      className="block h-full rounded-xl focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none"
    >
      <Card className="h-full transition-colors hover:bg-muted/50">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <FolderKanbanIcon className="size-4 text-muted-foreground" aria-hidden="true" />
            <span className="truncate">{project.name}</span>
            {project.isMuted && <BellOffIcon className="size-4 text-muted-foreground" aria-label={t("muted")} />}
          </CardTitle>
          <CardDescription className="flex flex-wrap items-center gap-1.5">
            <span className="truncate">
              {teamDisplayName(tn, { name: project.teamName, isPersonal: project.isPersonalTeam })}
            </span>
            <Badge variant="secondary">{tl(`teamRole.${project.role}`)}</Badge>
            {project.archivedAt && <Badge variant="outline">{t("archived")}</Badge>}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <dl className="grid grid-cols-2 gap-2 text-center">
            <div>
              <dt className="text-xs text-muted-foreground">{t("components")}</dt>
              <dd className="text-lg font-semibold tabular-nums">{project.componentCount}</dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">{t("open")}</dt>
              <dd className="text-lg font-semibold tabular-nums">
                {formatNumber(project.openCount, locale)}
                {project.openP1 > 0 && (
                  <span className="ml-1 text-xs font-normal text-red-700 dark:text-red-400">
                    {t("openP1", { count: project.openP1 })}
                  </span>
                )}
              </dd>
            </div>
          </dl>
        </CardContent>
      </Card>
    </Link>
  );
}

/** Projects of the user's teams, and project creation (member+ of the chosen team). */
export default async function ProjectsPage() {
  const session = await requireSession();
  const [t, tn] = await Promise.all([getTranslations("projects"), getTranslations("names")]);
  const db = getDb();
  const [projects, teams] = await Promise.all([
    listProjectsForUser(db, session.user.id),
    listTeamsForProjectCreation(db, session.user.id),
  ]);
  const active = projects.filter((p) => !p.archivedAt);
  const archived = projects.filter((p) => p.archivedAt);

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-2xl font-semibold">{t("title")}</h1>
        <p className="text-sm text-muted-foreground">{t("intro")}</p>
      </div>

      <div className="grid gap-6 lg:grid-cols-[1fr_20rem]">
        <div className="flex flex-col gap-6">
          {active.length === 0 ? (
            <Card>
              <CardContent className="text-sm text-muted-foreground">{t("empty")}</CardContent>
            </Card>
          ) : (
            <ul className="grid gap-3 sm:grid-cols-2 2xl:grid-cols-3">
              {active.map((p) => (
                <li key={p.id}>
                  <ProjectCard project={p} />
                </li>
              ))}
            </ul>
          )}
          {archived.length > 0 && (
            <details>
              <summary className="cursor-pointer text-sm text-muted-foreground hover:text-foreground">
                {t("archivedList", { count: archived.length })}
              </summary>
              <ul className="mt-3 grid gap-3 sm:grid-cols-2 2xl:grid-cols-3">
                {archived.map((p) => (
                  <li key={p.id}>
                    <ProjectCard project={p} />
                  </li>
                ))}
              </ul>
            </details>
          )}
        </div>

        <Card className="h-fit">
          <CardHeader>
            <CardTitle>{t("new.title")}</CardTitle>
            <CardDescription>{t("new.description")}</CardDescription>
          </CardHeader>
          <CardContent>
            {teams.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t("new.noTeam")}</p>
            ) : (
              <ActionForm action={createProjectAction} className="flex flex-col gap-3">
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="project-team">{t("new.team")}</Label>
                  <NativeSelect id="project-team" name="teamId" required>
                    {teams.map((team) => (
                      <NativeSelectOption key={team.id} value={team.id}>
                        {teamDisplayName(tn, team)}
                      </NativeSelectOption>
                    ))}
                  </NativeSelect>
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="project-name">{t("new.name")}</Label>
                  <Input id="project-name" name="name" minLength={2} maxLength={100} required />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="project-description">
                    {t("new.description_")}{" "}
                    <span className="font-normal text-muted-foreground">{t("new.optional")}</span>
                  </Label>
                  <Textarea id="project-description" name="description" maxLength={500} rows={2} />
                </div>
                <SubmitButton pendingLabel={t("new.pending")}>{t("new.submit")}</SubmitButton>
              </ActionForm>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

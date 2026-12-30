import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { ArchiveIcon, ArchiveRestoreIcon, ArrowLeftIcon, BellIcon, BellOffIcon } from "lucide-react";
import { useLocale, useTranslations } from "next-intl";
import { getLocale, getTranslations } from "next-intl/server";
import { teamDisplayName } from "@/i18n/names";
import { ActionForm, SubmitButton } from "@/components/app-shell/forms";
import { StatTile } from "@/components/charts/stat-tile";
import { AddComponentPanel } from "@/components/projects/add-component-panel";
import { ComponentActions } from "@/components/projects/component-actions";
import { ComponentForm } from "@/components/projects/component-form";
import { TriageForm } from "@/components/projects/triage-form";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { LinkTabs } from "@/components/ui/link-tabs";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { PageNav } from "@/components/ui/page-nav";
import {
  DistroFixedBadge,
  KevBadge,
  MalwareBadge,
  PriorityBadge,
  SeverityBadge,
  TriageBadge,
  priorityStripe,
} from "@/components/vulns/badges";
import { VulnLink } from "@/components/vulns/vuln-link";
import { requireSession } from "@/lib/auth/guards";
import { hasTeamRole } from "@/lib/auth/roles";
import { getDb } from "@/lib/db/client";
import { formatDateTime, formatNumber, formatPercent } from "@/lib/format";
import { componentLabel } from "@/lib/queries/labels";
import { cn } from "@/lib/utils";
import {
  getProjectForUser,
  getProjectRiskSummary,
  listProjectComponents,
  listProjectMatches,
  listProjectVulnerabilities,
  PROJECT_VULNS_PAGE_SIZE,
  type ProjectComponent,
  type ProjectMatch,
} from "@/lib/queries/projects";
import {
  createComponentAction,
  deleteComponentAction,
  deleteProjectAction,
  setProjectArchivedAction,
  setProjectMuteAction,
  updateComponentAction,
} from "../actions";

export async function generateMetadata(): Promise<Metadata> {
  return { title: (await getTranslations("project"))("metaTitle") };
}

/** Matches listed per component before pointing to the aggregated view. */
const MATCHES_PER_COMPONENT = 50;

function ComponentMatches({
  matches,
  total,
  vulnsHref,
}: {
  matches: ProjectMatch[];
  total: number;
  vulnsHref: string;
}) {
  const t = useTranslations("project.component");
  const locale = useLocale();
  if (matches.length === 0) return <p className="text-sm text-muted-foreground">{t("noMatches")}</p>;
  return (
    <>
      <ul className="flex flex-col divide-y">
        {matches.map((m) => (
          <li
            key={m.vulnId}
            className={cn(
              "relative flex flex-col gap-1 py-2 pl-3 transition-colors hover:bg-muted/50 sm:flex-row sm:items-center sm:justify-between",
              priorityStripe(m.priority),
            )}
          >
            <div className="flex min-w-0 flex-col gap-1">
              <div className="flex flex-wrap items-center gap-1.5">
                <PriorityBadge priority={m.priority} />
                <VulnLink id={m.vulnId} className="text-sm font-semibold" />
                <SeverityBadge severity={m.severity} score={m.cvssScore} />
                {m.isKev && <KevBadge />}
                {m.kind === "malware" && <MalwareBadge />}
              </div>
              {m.title && <span className="truncate text-xs text-muted-foreground">{m.title}</span>}
            </div>
            <div className="flex flex-wrap items-center gap-1.5 sm:justify-end">
              {m.distroFixed && <DistroFixedBadge />}
              <TriageBadge status={m.triageStatus} />
            </div>
          </li>
        ))}
      </ul>
      {total > matches.length && (
        <p className="pt-2 text-xs text-muted-foreground">
          {t.rich("mostUrgent", {
            shown: matches.length,
            total: formatNumber(total, locale),
            link: (chunks) => (
              <Link href={vulnsHref} className="underline">
                {chunks}
              </Link>
            ),
          })}
        </p>
      )}
    </>
  );
}

function ComponentCard({
  component,
  matches,
  projectId,
  canEdit,
  showDistroFixed,
  vulnsHref,
}: {
  component: ProjectComponent;
  matches: ProjectMatch[];
  projectId: string;
  canEdit: boolean;
  showDistroFixed: boolean;
  vulnsHref: string;
}) {
  const t = useTranslations("project.component");
  const tl = useTranslations("labels");
  const locale = useLocale();
  const shown = showDistroFixed ? component.matchCount : component.matchCount - component.distroFixedCount;
  return (
    <li id={`component-${component.id}`} className="scroll-mt-20">
      <Card>
        <CardHeader>
          <CardTitle className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-sm break-words">
              <BreakableLabel value={componentLabel(component)} />
            </span>
            <Badge variant="secondary">{tl(`componentKind.${component.kind}`)}</Badge>
          </CardTitle>
          <CardDescription className="flex flex-wrap gap-x-3 gap-y-1 text-xs">
            <span>
              {t.rich("matchCount", {
                count: component.matchCount,
                value: formatNumber(component.matchCount, locale),
                strong: (chunks) => <span className="font-medium text-foreground tabular-nums">{chunks}</span>,
              })}
            </span>
            {component.kind === "os" && (
              <span>
                {t("distroFixedCount", {
                  count: component.distroFixedCount,
                  value: formatNumber(component.distroFixedCount, locale),
                })}
              </span>
            )}
            <span>
              {component.lastMatchedAt
                ? t("matchedOn", { date: formatDateTime(component.lastMatchedAt, locale) })
                : t("pending")}
            </span>
          </CardDescription>
          {canEdit && (
            <CardAction>
              <ComponentActions
                label={componentLabel(component)}
                initial={{
                  kind: component.kind,
                  ecosystem: component.ecosystem,
                  name: component.name,
                  vendor: component.vendor,
                  product: component.product,
                  notes: component.notes,
                }}
                updateAction={updateComponentAction.bind(null, projectId, component.id)}
                deleteAction={deleteComponentAction.bind(null, projectId, component.id)}
              />
            </CardAction>
          )}
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {component.notes && <p className="text-sm whitespace-pre-line text-muted-foreground">{component.notes}</p>}
          <details open={shown > 0 && shown <= 10}>
            <summary className="cursor-pointer text-sm font-medium">
              {t("vulnerabilities", { value: formatNumber(shown, locale) })}
            </summary>
            <div className="pt-2">
              <ComponentMatches matches={matches} total={shown} vulnsHref={vulnsHref} />
            </div>
          </details>
        </CardContent>
      </Card>
    </li>
  );
}

/** Project: components (CRUD for members), per-component and aggregated vulnerabilities, triage. */

/** Component label that wraps after `/` or `:` (never inside a name) on narrow screens. */
function BreakableLabel({ value }: { value: string }) {
  const parts = value.split(/(?<=[/:])/);
  return (
    <>
      {parts.map((part, i) => (
        <span key={i}>
          {part}
          {i < parts.length - 1 && <wbr />}
        </span>
      ))}
    </>
  );
}

export default async function ProjectPage({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const session = await requireSession();
  const [t, tl, tn, locale] = await Promise.all([
    getTranslations("project"),
    getTranslations("labels"),
    getTranslations("names"),
    getLocale(),
  ]);
  const { id } = await params;
  const query = await searchParams;
  const db = getDb();
  const project = await getProjectForUser(db, session.user.id, id);
  if (!project) notFound();

  const view = query.view === "components" ? "components" : "vulns";
  const showDistroFixed = query.distroFixed === "1";
  const showClosed = query.closed === "1";
  const page = Math.max(1, Number.parseInt(typeof query.page === "string" ? query.page : "1", 10) || 1);
  const canEdit = hasTeamRole(project.role, "member");
  const canAdmin = hasTeamRole(project.role, "admin");

  const [components, summary, matches, vulns] = await Promise.all([
    listProjectComponents(db, project.id),
    getProjectRiskSummary(db, project.id),
    view === "components"
      ? listProjectMatches(db, project.id, { perComponent: MATCHES_PER_COMPONENT, includeDistroFixed: showDistroFixed })
      : Promise.resolve([]),
    view === "vulns"
      ? listProjectVulnerabilities(db, project.id, {
          includeClosed: showClosed,
          includeDistroFixed: showDistroFixed,
          page,
        })
      : Promise.resolve(null),
  ]);
  const matchesByComponent = Map.groupBy(matches, (m) => m.componentId);
  const base = `/projects/${project.id}`;
  /** Project URL keeping the current filters, with some of them changed. */
  const href = (changes: { view?: "components" | null; distroFixed?: boolean; closed?: boolean; page?: number }) => {
    const params = new URLSearchParams();
    if (changes.view === undefined ? view === "components" : changes.view === "components")
      params.set("view", "components");
    if (changes.distroFixed ?? showDistroFixed) params.set("distroFixed", "1");
    if (changes.closed ?? showClosed) params.set("closed", "1");
    if (changes.page && changes.page > 1) params.set("page", String(changes.page));
    const qs = params.toString();
    return qs ? `${base}?${qs}` : base;
  };
  const hasOs = components.some((c) => c.kind === "os");
  const distroFixedToggle = hasOs && (
    <Link href={href({ distroFixed: !showDistroFixed })} className="text-sm underline-offset-2 hover:underline">
      {t(showDistroFixed ? "hideDistroFixed" : "showDistroFixed")}
    </Link>
  );

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-3">
        <Link
          href="/projects"
          className="inline-flex w-fit items-center gap-1 text-sm text-muted-foreground hover:text-foreground"
        >
          <ArrowLeftIcon className="size-4" aria-hidden="true" /> {t("back")}
        </Link>
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="flex flex-col gap-1">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-2xl font-semibold break-all">{project.name}</h1>
              {project.archivedAt && <Badge variant="outline">{t("archived")}</Badge>}
            </div>
            <p className="flex flex-wrap items-center gap-1.5 text-sm text-muted-foreground">
              {teamDisplayName(tn, { name: project.teamName, isPersonal: project.isPersonalTeam })}
              <Badge variant="secondary">{t("yourRole", { role: tl(`teamRole.${project.role}`) })}</Badge>
            </p>
            {project.description && <p className="text-sm text-muted-foreground">{project.description}</p>}
          </div>
          <div className="flex flex-wrap gap-2">
            <form action={setProjectMuteAction.bind(null, project.id, !project.isMuted)}>
              <Button type="submit" variant="outline" size="sm" title={project.isMuted ? t("mutedTitle") : undefined}>
                {project.isMuted ? <BellIcon aria-hidden="true" /> : <BellOffIcon aria-hidden="true" />}
                {t(project.isMuted ? "unmute" : "mute")}
              </Button>
            </form>
            {canAdmin && (
              <form action={setProjectArchivedAction.bind(null, project.id, !project.archivedAt)}>
                <Button type="submit" variant="outline" size="sm">
                  {project.archivedAt ? <ArchiveRestoreIcon aria-hidden="true" /> : <ArchiveIcon aria-hidden="true" />}
                  {t(project.archivedAt ? "restore" : "archive")}
                </Button>
              </form>
            )}
          </div>
        </div>
        {project.archivedAt && <p className="text-sm text-muted-foreground">{t("archivedHelp")}</p>}
      </div>

      <section aria-labelledby="summary-title">
        <h2 id="summary-title" className="sr-only">
          {t("summary.title")}
        </h2>
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <StatTile label={t("summary.p1")} value={summary.p1} tone="critical" />
          <StatTile label={t("summary.p2")} value={summary.p2} tone="serious" />
          <StatTile label={t("summary.kev")} value={summary.kev} tone="critical" />
          <StatTile
            label={t("summary.untriaged")}
            value={summary.untriaged}
            hint={t("summary.open", { count: summary.open })}
          />
        </div>
      </section>

      {canEdit && (
        <AddComponentPanel label={t("addTitle")} closeLabel={t("addClose")} isInitiallyOpen={components.length === 0}>
          <Card>
            <CardHeader>
              <CardTitle>{t("addTitle")}</CardTitle>
              <CardDescription>{t("addDescription")}</CardDescription>
            </CardHeader>
            <CardContent>
              <ComponentForm action={createComponentAction.bind(null, project.id)} />
            </CardContent>
          </Card>
        </AddComponentPanel>
      )}

      <LinkTabs
        label={t("views")}
        items={[
          {
            href: href({ view: null, page: 1 }),
            label: t("vulnsTabCount", { count: summary.open }),
            isActive: view === "vulns",
          },
          {
            href: href({ view: "components", page: 1 }),
            label: t("componentsTab", { count: components.length }),
            isActive: view === "components",
          },
        ]}
      />

      {view === "components" ? (
        <div className="flex flex-col gap-4">
          {distroFixedToggle}

          {components.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("noComponents")}</p>
          ) : (
            <ul className="flex flex-col gap-3">
              {components.map((c) => (
                <ComponentCard
                  key={c.id}
                  component={c}
                  matches={matchesByComponent.get(c.id) ?? []}
                  projectId={project.id}
                  canEdit={canEdit}
                  showDistroFixed={showDistroFixed}
                  vulnsHref={href({ view: null })}
                />
              ))}
            </ul>
          )}
        </div>
      ) : vulns ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("vulnsTab")}</CardTitle>
            <CardDescription className="flex flex-wrap items-center gap-x-3">
              <span>
                {t(showClosed ? "vulnsTotal" : "vulnsTotalOpen", {
                  count: vulns.total,
                  value: formatNumber(vulns.total, locale),
                })}
              </span>
              <Link href={href({ closed: !showClosed })} className="underline-offset-2 hover:underline">
                {t(showClosed ? "hideClosed" : "showClosed")}
              </Link>
              {distroFixedToggle}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            {vulns.rows.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t(components.length === 0 ? "noComponents" : "nothing")}</p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-0">{t("columns.priority")}</TableHead>
                    <TableHead>{t("columns.vulnerability")}</TableHead>
                    <TableHead>{t("columns.components")}</TableHead>
                    <TableHead className="hidden lg:table-cell">EPSS</TableHead>
                    <TableHead>{t("columns.triage")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {vulns.rows.map((v) => (
                    <TableRow key={v.vulnId} className="relative">
                      <TableCell className={cn("align-top", priorityStripe(v.priority))}>
                        <PriorityBadge priority={v.priority} />
                      </TableCell>
                      <TableCell className="max-w-72 min-w-40 align-top whitespace-normal xl:max-w-xl">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <VulnLink id={v.vulnId} className="font-semibold whitespace-nowrap" />
                          <SeverityBadge severity={v.severity} score={v.cvssScore} />
                          {v.isKev && <KevBadge />}
                          {v.kind === "malware" && <MalwareBadge />}
                        </div>
                        {v.title && <p className="mt-1 line-clamp-2 text-sm text-muted-foreground">{v.title}</p>}
                      </TableCell>
                      <TableCell className="max-w-56 min-w-36 align-top whitespace-normal xl:max-w-md">
                        {v.isDistroFixed && <DistroFixedBadge />}
                        <ul className="mt-1 flex flex-col font-mono text-xs">
                          {v.components.slice(0, 5).map((c) => (
                            <li key={c} className="break-words">
                              <BreakableLabel value={c} />
                            </li>
                          ))}
                          {v.components.length > 5 && (
                            <li className="text-muted-foreground">+{v.components.length - 5}</li>
                          )}
                        </ul>
                      </TableCell>
                      <TableCell className="hidden align-top tabular-nums lg:table-cell">
                        {formatPercent(v.epssScore, locale)}
                      </TableCell>
                      <TableCell className="min-w-48 align-top whitespace-normal">
                        {canEdit ? (
                          <details className="relative z-10">
                            <summary className="cursor-pointer list-none">
                              <TriageBadge status={v.triageStatus} />{" "}
                              <span className="text-xs text-muted-foreground underline">{t("triageAction")}</span>
                            </summary>
                            <div className="pt-2">
                              <TriageForm
                                projectId={project.id}
                                vulnId={v.vulnId}
                                status={v.triageStatus}
                                note={v.triageNote}
                                idPrefix={`t-${v.vulnId}`}
                              />
                            </div>
                          </details>
                        ) : (
                          <TriageBadge status={v.triageStatus} />
                        )}
                        {v.triageNote && !canEdit && (
                          <p className="mt-1 text-xs text-muted-foreground">{v.triageNote}</p>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
            <PageNav
              page={vulns.page}
              lastPage={Math.max(1, Math.ceil(vulns.total / PROJECT_VULNS_PAGE_SIZE))}
              hrefFor={(p) => href({ page: p })}
            />
          </CardContent>
        </Card>
      ) : null}

      {canAdmin && (
        <details className="rounded-lg border border-destructive/30 p-3">
          <summary className="cursor-pointer text-sm font-medium text-destructive">{t("deleteTitle")}</summary>
          <ActionForm action={deleteProjectAction.bind(null, project.id)} className="flex flex-col gap-3 pt-3">
            <p className="text-sm text-muted-foreground">{t("deleteHelp")}</p>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" name="confirm" required className="size-4 accent-destructive" />
              {t("deleteConfirm", { name: project.name })}
            </label>
            <SubmitButton variant="destructive" className="w-fit" pendingLabel={t("component.deleting")}>
              {t("deleteSubmit")}
            </SubmitButton>
          </ActionForm>
        </details>
      )}
    </div>
  );
}

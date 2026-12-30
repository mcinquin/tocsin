import Link from "next/link";
import { BugIcon, ExternalLinkIcon, FlameIcon, GaugeIcon, ShieldAlertIcon, UsersIcon, WrenchIcon } from "lucide-react";
import { getLocale, getTranslations } from "next-intl/server";
import { teamDisplayName, userDisplayName } from "@/i18n/names";
import { EpssChart } from "@/components/charts/epss-chart";
import { TriageForm } from "@/components/projects/triage-form";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  DistroFixedBadge,
  KevBadge,
  MalwareBadge,
  PriorityBadge,
  SeverityBadge,
  TriageBadge,
} from "@/components/vulns/badges";
import { fixedVersionsOf, formatOsvRanges, formatProductBounds, isSafeHttpUrl } from "@/components/vulns/format";
import { hasTeamRole } from "@/lib/auth/roles";
import { daysUntil, formatDate, formatDateTime, formatPercent } from "@/lib/format";
import { componentLabel, providerLabel, sourceLabel } from "@/lib/queries/labels";
import { formatPlatformRequirements } from "@/lib/vuln/platforms";
import { cn } from "@/lib/utils";
import type { VulnerabilityView } from "./data";

/** Fix lines shown in "key facts"; the full lists stay in the technical details. */
const MAX_FIX_LINES = 5;

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-col gap-0.5">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="text-sm">{children}</dd>
    </div>
  );
}

/** One row of the key facts: an icon, a label and its content. */
function Fact({
  icon: Icon,
  label,
  tone,
  children,
}: {
  icon: React.ComponentType<{ className?: string }>;
  label: string;
  tone?: "danger";
  children: React.ReactNode;
}) {
  return (
    <div className="grid grid-cols-[1.25rem_1fr] content-start gap-x-2 gap-y-0.5">
      <Icon
        className={cn("mt-0.5 size-4 text-muted-foreground", tone === "danger" && "text-destructive")}
        aria-hidden="true"
      />
      <dt className={cn("text-sm font-medium", tone === "danger" && "text-destructive")}>{label}</dt>
      <dd className="col-start-2 text-sm text-muted-foreground">{children}</dd>
    </div>
  );
}

/** Matches grouped by project, in the order of the query. */
function matchesByProject(matches: VulnerabilityView["matches"]) {
  const byProject = new Map<string, VulnerabilityView["matches"]>();
  for (const m of matches) byProject.set(m.projectId, [...(byProject.get(m.projectId) ?? []), m]);
  return byProject;
}

/** Fixed versions announced by the sources (packages, then products), deduplicated. */
function announcedFixes(view: VulnerabilityView): string[] {
  const fromPackages = view.packages.flatMap((p) => {
    const fixed = p.firstPatched ? [p.firstPatched] : fixedVersionsOf(p.ranges);
    return fixed.length ? [`${p.ecosystem} ${p.name} → ${fixed.join(", ")}`] : [];
  });
  const fromProducts = view.products.flatMap((p) =>
    p.status === "affected" && p.versionEndExcluding ? [`${p.vendor} ${p.product} → ${p.versionEndExcluding}`] : [],
  );
  return [...new Set([...fromPackages, ...fromProducts])];
}

/** Identifier, badges, title and dates. `showId` is false where a dialog title already shows the id. */
export async function VulnHeader({ view, showId }: { view: VulnerabilityView; showId: boolean }) {
  const [t, locale] = await Promise.all([getTranslations("vuln"), getLocale()]);
  const { vuln } = view;
  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap items-center gap-2">
        {showId && <h1 className="font-mono text-2xl font-semibold break-all">{vuln.id}</h1>}
        <PriorityBadge priority={vuln.priority} long />
        <SeverityBadge severity={vuln.severity} score={vuln.cvssScore} />
        {vuln.isKev && <KevBadge ransomware={vuln.kevRansomware} />}
        {vuln.kind === "malware" && <MalwareBadge />}
        {vuln.rejected && <Badge variant="destructive">{t("rejected")}</Badge>}
        {vuln.withdrawnAt && (
          <Badge variant="destructive">{t("withdrawnOn", { date: formatDate(vuln.withdrawnAt, locale) })}</Badge>
        )}
      </div>
      {vuln.title && <p className="text-lg">{vuln.title}</p>}
      <p className="text-xs text-muted-foreground">
        {t("published")} {formatDate(vuln.publishedAt, locale)} · {t("modified")} {formatDate(vuln.modifiedAt, locale)}
      </p>
    </div>
  );
}

/**
 * What to know first: why this priority, active exploitation and its CISA due date, the EPSS
 * trend, whether it affects the user's components (with triage), and whether a fix exists.
 */
export async function VulnKeyFacts({ view, now = new Date() }: { view: VulnerabilityView; now?: Date }) {
  const [t, tl, tf, tn, locale] = await Promise.all([
    getTranslations("vuln"),
    getTranslations("labels"),
    getTranslations("dashboard.focus"),
    getTranslations("names"),
    getLocale(),
  ]);
  const { vuln, kev } = view;
  const pct = (value: number | null, digits?: number) => formatPercent(value, locale, digits);
  const reason = (value: string) => {
    const key = `priorityReason.${value}` as "priorityReason.kev";
    return tl.has(key) ? tl(key) : value;
  };
  const daysLeft = vuln.kevDueAt ? daysUntil(vuln.kevDueAt, now) : null;
  const due =
    daysLeft === null
      ? null
      : daysLeft === 0
        ? tf("dueToday")
        : daysLeft > 0
          ? tf("dueIn", { count: daysLeft })
          : tf("overdue", { count: -daysLeft });
  const byProject = matchesByProject(view.matches);
  const fixes = announcedFixes(view);
  const distroFixed = view.matches.filter((m) => m.distroFixed).map((m) => componentLabel(m));

  return (
    <Card className="border-primary/30">
      <CardHeader>
        <CardTitle>{t("keyFacts.title")}</CardTitle>
      </CardHeader>
      <CardContent>
        <dl className="grid gap-4 sm:grid-cols-2">
          <Fact icon={ShieldAlertIcon} label={t("why")}>
            {vuln.priorityReasons.length === 0 ? (
              t("noSignal")
            ) : (
              <ul className="list-disc pl-4">
                {vuln.priorityReasons.map((r) => (
                  <li key={r}>{reason(r)}</li>
                ))}
              </ul>
            )}
          </Fact>

          {vuln.isKev && (
            <Fact icon={FlameIcon} label={t("keyFacts.exploited")} tone="danger">
              {due && (
                <p className={cn(daysLeft !== null && daysLeft < 0 && "font-medium text-destructive")}>
                  {due} ({formatDate(vuln.kevDueAt, locale)})
                </p>
              )}
              {vuln.kevRansomware && <p>{t("kev.ransomware")}</p>}
              {kev?.requiredAction && <p>{t("keyFacts.action", { action: kev.requiredAction })}</p>}
            </Fact>
          )}

          <Fact icon={GaugeIcon} label="EPSS">
            {vuln.epssScore === null ? (
              "—"
            ) : (
              <>
                <span className="font-medium text-foreground">{pct(vuln.epssScore)}</span>
                {vuln.epssPercentile !== null && <> · {t("percentile", { value: pct(vuln.epssPercentile, 0) })}</>}
                {vuln.epssDelta7d !== null && vuln.epssDelta7d !== 0 && (
                  <p className={cn(vuln.epssDelta7d >= 0.05 && "font-medium text-amber-700 dark:text-amber-400")}>
                    {t("epssDelta", { value: `${vuln.epssDelta7d > 0 ? "+" : "−"}${pct(Math.abs(vuln.epssDelta7d))}` })}
                  </p>
                )}
              </>
            )}
          </Fact>

          <Fact icon={UsersIcon} label={t("keyFacts.affects")}>
            {byProject.size === 0 ? (
              t("keyFacts.affectsNone")
            ) : (
              <ul className="flex flex-col gap-1">
                {[...byProject.entries()].map(([projectId, rows]) => {
                  const head = rows[0]!;
                  return (
                    <li key={projectId} className="flex flex-wrap items-center gap-1.5">
                      <Link href={`/projects/${projectId}`} className="font-medium text-foreground hover:underline">
                        {head.projectName}
                      </Link>
                      <span className="text-xs">
                        {teamDisplayName(tn, { name: head.teamName, isPersonal: head.isPersonalTeam })} ·{" "}
                        {t("keyFacts.components", { count: rows.length })}
                      </span>
                      <TriageBadge status={head.triageStatus} />
                    </li>
                  );
                })}
              </ul>
            )}
          </Fact>

          <Fact icon={WrenchIcon} label={t("keyFacts.fix")}>
            {fixes.length === 0 && distroFixed.length === 0 ? (
              t("keyFacts.fixNone")
            ) : (
              <ul className="flex flex-col gap-0.5">
                {distroFixed.length > 0 && <li>{t("keyFacts.distroFixed", { components: distroFixed.join(", ") })}</li>}
                {fixes.slice(0, MAX_FIX_LINES).map((fix) => (
                  <li key={fix} className="font-mono text-xs break-words">
                    {fix}
                  </li>
                ))}
                {fixes.length > MAX_FIX_LINES && (
                  <li className="text-xs">{t("keyFacts.more", { count: fixes.length - MAX_FIX_LINES })}</li>
                )}
              </ul>
            )}
          </Fact>

          {vuln.kind === "malware" && (
            <Fact icon={BugIcon} label={t("keyFacts.malware")} tone="danger">
              {t("keyFacts.malwareHelp")}
            </Fact>
          )}
        </dl>
      </CardContent>
    </Card>
  );
}

/** Description from the sources. */
export async function VulnDescription({ view }: { view: VulnerabilityView }) {
  if (!view.vuln.description) return null;
  const t = await getTranslations("vuln");
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("description")}</CardTitle>
      </CardHeader>
      <CardContent>
        <p className="text-sm whitespace-pre-line text-muted-foreground">{view.vuln.description}</p>
      </CardContent>
    </Card>
  );
}

/** The user's affected components per project, with the triage form and its history. */
export async function VulnMatches({ view }: { view: VulnerabilityView }) {
  const [t, tl, tn, locale] = await Promise.all([
    getTranslations("vuln"),
    getTranslations("labels"),
    getTranslations("names"),
    getLocale(),
  ]);
  const byProject = matchesByProject(view.matches);
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("matches.title")}</CardTitle>
        <CardDescription>{t("matches.description")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {byProject.size === 0 ? (
          <p className="text-sm text-muted-foreground">{t("matches.empty")}</p>
        ) : (
          [...byProject.entries()].map(([projectId, rows]) => {
            const head = rows[0]!;
            const canTriage = hasTeamRole(head.role, "member");
            const projectHistory = view.history.filter((h) => h.projectId === projectId);
            return (
              <section
                key={projectId}
                className="flex flex-col gap-3 rounded-lg border p-3"
                aria-labelledby={`project-${projectId}`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 id={`project-${projectId}`} className="font-medium">
                    <Link href={`/projects/${projectId}`} className="hover:underline">
                      {head.projectName}
                    </Link>{" "}
                    <span className="text-sm font-normal text-muted-foreground">
                      · {teamDisplayName(tn, { name: head.teamName, isPersonal: head.isPersonalTeam })}
                    </span>
                    {head.projectArchivedAt && (
                      <Badge variant="outline" className="ml-2">
                        {t("matches.archived")}
                      </Badge>
                    )}
                  </h3>
                  <TriageBadge status={head.triageStatus} />
                </div>
                <ul className="flex flex-col gap-2">
                  {rows.map((m) => (
                    <li key={m.componentId} className="flex flex-wrap items-center gap-2 text-sm">
                      <Link
                        href={`/projects/${projectId}?view=components#component-${m.componentId}`}
                        className="font-mono hover:underline"
                      >
                        {componentLabel(m)}
                      </Link>
                      {m.distroFixed && <DistroFixedBadge />}
                    </li>
                  ))}
                </ul>
                {canTriage ? (
                  <TriageForm
                    projectId={projectId}
                    vulnId={view.vuln.id}
                    status={head.triageStatus}
                    note={head.triageNote}
                    idPrefix={`triage-${projectId}`}
                  />
                ) : (
                  head.triageNote && (
                    <p className="text-sm text-muted-foreground">{t("matches.note", { note: head.triageNote })}</p>
                  )
                )}
                {projectHistory.length > 0 && (
                  <details className="text-sm">
                    <summary className="cursor-pointer text-muted-foreground hover:text-foreground">
                      {t("matches.history", { count: projectHistory.length })}
                    </summary>
                    <ol className="mt-2 flex flex-col gap-1.5 border-l pl-3">
                      {projectHistory.map((h) => (
                        <li key={h.id}>
                          <span className="text-xs text-muted-foreground">{formatDateTime(h.changedAt, locale)}</span> ·{" "}
                          {t("matches.change", {
                            user: h.changedBy ? userDisplayName(tn, h.changedBy) : t("matches.deletedUser"),
                            change: `${h.fromStatus ? `${tl(`triageStatus.${h.fromStatus}`)} → ` : ""}${tl(`triageStatus.${h.toStatus}`)}`,
                          })}
                          {h.note && <div className="text-xs whitespace-pre-line text-muted-foreground">{h.note}</div>}
                        </li>
                      ))}
                    </ol>
                  </details>
                )}
              </section>
            );
          })
        )}
      </CardContent>
    </Card>
  );
}

/** Everything else, for the full page: scores, identifiers, EPSS history, affected versions, references. */
export async function VulnTechnicalDetails({ view }: { view: VulnerabilityView }) {
  const [t, locale] = await Promise.all([getTranslations("vuln"), getLocale()]);
  const { vuln } = view;
  const date = (value: Date | string | null) => formatDate(value, locale);
  const pct = (value: number | null, digits?: number) => formatPercent(value, locale, digits);
  // Values from the sources: unknown ones (newer than this version) are shown as they are.
  const ssvc = (value: string) => {
    const key = `ssvc.values.${value}` as "ssvc.values.none";
    return t.has(key) ? t(key) : value;
  };
  const rangeWords = { and: t("ranges.and"), allVersions: t("ranges.allVersions") };

  return (
    <>
      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>{t("details.title")}</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <dl className="grid grid-cols-2 gap-4 sm:grid-cols-3">
              <Field label="CVSS">
                {vuln.cvssScore !== null ? (
                  <>
                    <span className="font-medium tabular-nums">{vuln.cvssScore.toFixed(1)}</span> (v{vuln.cvssVersion}
                    {vuln.cvssProvider ? `, ${providerLabel(vuln.cvssProvider, view.providerNames)}` : ""})
                  </>
                ) : (
                  t("notRated")
                )}
              </Field>
              {vuln.nvdStatus && <Field label={t("nvdStatus")}>{vuln.nvdStatus}</Field>}
              {vuln.isKev && <Field label={t("kev.added")}>{date(vuln.kevAddedAt)}</Field>}
              {(vuln.ssvcExploitation || vuln.ssvcAutomatable || vuln.ssvcTechnicalImpact) && (
                <Field label="SSVC (CISA)">
                  <ul className="text-sm">
                    {vuln.ssvcExploitation && <li>{t("ssvc.exploitation", { value: ssvc(vuln.ssvcExploitation) })}</li>}
                    {vuln.ssvcAutomatable && <li>{t("ssvc.automatable", { value: ssvc(vuln.ssvcAutomatable) })}</li>}
                    {vuln.ssvcTechnicalImpact && (
                      <li>{t("ssvc.technicalImpact", { value: ssvc(vuln.ssvcTechnicalImpact) })}</li>
                    )}
                  </ul>
                </Field>
              )}
            </dl>
            {vuln.cvssVector && (
              <div className="flex flex-col gap-0.5">
                <span className="text-xs text-muted-foreground">{t("cvssVector")}</span>
                <code className="rounded-md bg-muted px-2 py-1 font-mono text-xs break-all">{vuln.cvssVector}</code>
              </div>
            )}
          </CardContent>
        </Card>

        {(view.aliases.length > 0 || view.sources.length > 0 || vuln.cwes.length > 0) && (
          <Card>
            <CardHeader>
              <CardTitle>{t("ids.title")}</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              {view.aliases.length > 0 && (
                <div className="flex flex-col gap-1">
                  <span className="text-xs text-muted-foreground">{t("ids.aliases")}</span>
                  <ul className="flex flex-wrap gap-1">
                    {view.aliases.map((a) => (
                      <li key={a}>
                        <Badge variant="outline" className="font-mono">
                          {a}
                        </Badge>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {view.sources.length > 0 && (
                <div className="flex flex-col gap-1">
                  <span className="text-xs text-muted-foreground">{t("ids.sources")}</span>
                  <ul className="flex flex-col gap-0.5 text-sm">
                    {view.sources.map((s) => (
                      <li key={`${s.source}-${s.sourceId}`}>
                        {sourceLabel(s.source)} · <span className="font-mono text-xs">{s.sourceId}</span>
                        <span className="text-xs text-muted-foreground">
                          {" "}
                          ({t("ids.fetchedOn", { date: date(s.fetchedAt) })})
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {vuln.cwes.length > 0 && (
                <div className="flex flex-col gap-1">
                  <span className="text-xs text-muted-foreground">{t("ids.cwes")}</span>
                  <ul className="flex flex-wrap gap-1">
                    {vuln.cwes.map((cwe) => {
                      const num = /^CWE-(\d+)$/.exec(cwe)?.[1];
                      return (
                        <li key={cwe}>
                          {num ? (
                            <a
                              href={`https://cwe.mitre.org/data/definitions/${num}.html`}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="font-mono text-xs underline-offset-2 hover:underline"
                            >
                              {cwe}
                            </a>
                          ) : (
                            <span className="font-mono text-xs">{cwe}</span>
                          )}
                        </li>
                      );
                    })}
                  </ul>
                </div>
              )}
            </CardContent>
          </Card>
        )}
      </div>

      {view.epssHistory.length > 1 && (
        <Card>
          <CardHeader>
            <CardTitle>{t("epss.title")}</CardTitle>
            <CardDescription>{t("epss.description")}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <EpssChart data={view.epssHistory} />
            <details className="text-sm">
              <summary className="cursor-pointer text-muted-foreground hover:text-foreground">{t("showTable")}</summary>
              <Table className="mt-2">
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("epss.date")}</TableHead>
                    <TableHead className="text-right">{t("epss.score")}</TableHead>
                    <TableHead className="text-right">{t("epss.percentile")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {[...view.epssHistory].reverse().map((p) => (
                    <TableRow key={p.date}>
                      <TableCell>{date(p.date)}</TableCell>
                      <TableCell className="text-right tabular-nums">{pct(p.score, 2)}</TableCell>
                      <TableCell className="text-right tabular-nums">{pct(p.percentile, 0)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </details>
          </CardContent>
        </Card>
      )}

      {view.packages.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>{t("packages.title")}</CardTitle>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("packages.ecosystem")}</TableHead>
                  <TableHead>{t("packages.package")}</TableHead>
                  <TableHead>{t("packages.versions")}</TableHead>
                  <TableHead>{t("packages.fixedIn")}</TableHead>
                  <TableHead className="hidden md:table-cell">{t("source")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {view.packages.map((p) => {
                  const ranges = p.vulnerableRange ? [p.vulnerableRange] : formatOsvRanges(p.ranges, rangeWords);
                  const fixed = p.firstPatched ? [p.firstPatched] : fixedVersionsOf(p.ranges);
                  return (
                    <TableRow key={p.id}>
                      <TableCell className="align-top">{p.ecosystem}</TableCell>
                      <TableCell className="align-top font-mono text-xs break-all whitespace-normal">
                        {p.name}
                      </TableCell>
                      <TableCell className="align-top text-xs whitespace-normal">
                        {ranges.length > 0
                          ? ranges.map((r, i) => <div key={i}>{r}</div>)
                          : p.versions.length > 0
                            ? `${p.versions.slice(0, 10).join(", ")}${p.versions.length > 10 ? "…" : ""}`
                            : "—"}
                      </TableCell>
                      <TableCell className="align-top font-mono text-xs whitespace-normal">
                        {fixed.length ? fixed.join(", ") : "—"}
                      </TableCell>
                      <TableCell className="hidden align-top text-xs text-muted-foreground md:table-cell">
                        {sourceLabel(p.source)}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      {view.products.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>{t("products.title")}</CardTitle>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("products.vendor")}</TableHead>
                  <TableHead>{t("products.product")}</TableHead>
                  <TableHead>{t("products.versions")}</TableHead>
                  <TableHead>{t("products.status")}</TableHead>
                  <TableHead className="hidden md:table-cell">{t("source")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {view.products.slice(0, 200).map((p) => (
                  <TableRow key={p.id}>
                    <TableCell className="align-top font-mono text-xs">{p.vendor}</TableCell>
                    <TableCell className="align-top font-mono text-xs">{p.product}</TableCell>
                    <TableCell className="align-top text-xs whitespace-normal">
                      {formatProductBounds(p, rangeWords)}
                      {formatPlatformRequirements(p.platforms) && (
                        <span className="block text-muted-foreground">
                          {t("products.on", { platforms: formatPlatformRequirements(p.platforms) })}
                        </span>
                      )}
                    </TableCell>
                    <TableCell className="align-top text-xs">
                      {t(
                        p.status === "affected"
                          ? "products.affected"
                          : p.status === "unaffected"
                            ? "products.unaffected"
                            : "products.unknown",
                      )}
                    </TableCell>
                    <TableCell className="hidden align-top text-xs text-muted-foreground md:table-cell">
                      {sourceLabel(p.source)} ({p.matchKind.toUpperCase()})
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            {view.products.length > 200 && (
              <p className="mt-2 text-xs text-muted-foreground">
                {t("products.truncated", { shown: 200, total: view.products.length })}
              </p>
            )}
          </CardContent>
        </Card>
      )}

      {view.metrics.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>{t("metrics.title")}</CardTitle>
            <CardDescription>{t("metrics.description")}</CardDescription>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("metrics.provider")}</TableHead>
                  <TableHead>{t("metrics.version")}</TableHead>
                  <TableHead className="text-right">{t("metrics.score")}</TableHead>
                  <TableHead>{t("metrics.vector")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {view.metrics.map((m) => (
                  <TableRow key={m.id}>
                    <TableCell className="align-top">
                      <span title={m.provider}>{providerLabel(m.provider, view.providerNames)}</span>{" "}
                      {m.type === "primary" && <Badge variant="secondary">{t("metrics.primary")}</Badge>}
                    </TableCell>
                    <TableCell className="align-top">{m.version}</TableCell>
                    <TableCell className="text-right align-top tabular-nums">{m.baseScore.toFixed(1)}</TableCell>
                    <TableCell className="align-top font-mono text-xs break-all whitespace-normal">
                      {m.vector}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      {view.references.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>{t("references.title")}</CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="flex flex-col gap-1.5 text-sm">
              {view.references.map((r) => (
                <li key={r.url} className="flex flex-wrap items-center gap-1.5">
                  {isSafeHttpUrl(r.url) ? (
                    <a
                      href={r.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex max-w-full items-center gap-1 break-all underline-offset-2 hover:underline"
                    >
                      {r.url}
                      <ExternalLinkIcon className="size-3 shrink-0" aria-hidden="true" />
                      <span className="sr-only">{t("references.newTab")}</span>
                    </a>
                  ) : (
                    <span className="break-all">{r.url}</span>
                  )}
                  {r.tags.map((tag) => (
                    <Badge key={tag} variant="outline">
                      {tag}
                    </Badge>
                  ))}
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      )}
    </>
  );
}

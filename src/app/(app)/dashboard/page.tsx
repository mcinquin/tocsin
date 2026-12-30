import type { Metadata } from "next";
import Link from "next/link";
import { CircleCheckIcon, HistoryIcon, InboxIcon } from "lucide-react";
import { getLocale, getTranslations } from "next-intl/server";
import { StaleSourcesAlert } from "@/components/admin/stale-sources-alert";
import { PublicationsChart } from "@/components/charts/publications-chart";
import { RiskMatrix } from "@/components/charts/risk-matrix";
import { SeverityBars } from "@/components/charts/severity-bars";
import { StatTile } from "@/components/charts/stat-tile";
import { FocusCard } from "@/components/dashboard/focus-card";
import { RankedBars } from "@/components/dashboard/ranked-bars";
import { buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { LinkTabs } from "@/components/ui/link-tabs";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { PriorityBadge, SeverityBadge, priorityStripe } from "@/components/vulns/badges";
import { VulnLink } from "@/components/vulns/vuln-link";
import { isAdminSession, requireSession } from "@/lib/auth/guards";
import { getDb } from "@/lib/db/client";
import { getEnv } from "@/lib/env";
import { formatDate, formatNumber, formatPercent } from "@/lib/format";
import { cn } from "@/lib/utils";
import { cweName } from "@/lib/queries/cwe-names";
import {
  countUntriaged,
  DASHBOARD_PERIODS,
  FOCUS_TABS,
  getDailyPublications,
  getDashboardStats,
  getFocusItems,
  getRiskMatrix,
  getSeverityBreakdown,
  getTopCwes,
  getTopExposedComponents,
  getTopVendors,
  getUntriagedAffected,
  parseDashboardPeriod,
  parseFocusTab,
  periodStart,
  type DashboardPeriod,
  type DashboardScope,
  type FocusTab,
} from "@/lib/queries/dashboard";
import { componentLabel } from "@/lib/queries/labels";
import { getNvdHistorySummary, getStaleSourceItems } from "@/lib/queries/sync";

export async function generateMetadata(): Promise<Metadata> {
  return { title: (await getTranslations("nav"))("dashboard") };
}

/** Explorer view matching each focus tab. */
const FOCUS_EXPLORER: Record<FocusTab, string> = {
  p1: "priority=1&sort=priority",
  kev: "kev=1&sort=modified_desc",
  epss: "sort=epss_desc&epssMin=10",
  critical: "severity=critical&sort=published_desc",
};

/** Overview of the catalogue or of the user's components (`?scope=mine`), charts over `?period=`. */
export default async function DashboardPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const session = await requireSession();
  const [t, tl, locale] = await Promise.all([getTranslations("dashboard"), getTranslations("labels"), getLocale()]);
  const num = (n: number) => formatNumber(n, locale);
  const params = await searchParams;
  const scope: DashboardScope = params.scope === "mine" ? "mine" : "all";
  const period: DashboardPeriod = parseDashboardPeriod(params.period);
  const focus: FocusTab = parseFocusTab(params.focus);
  const userId = session.user.id;
  const db = getDb();
  const now = new Date();

  const [stats, todo, focusItems, daily, breakdown, vendors, cwes, risk, top, untriaged, staleSources, backfill] =
    await Promise.all([
      getDashboardStats(db, userId, scope, now),
      countUntriaged(db, userId),
      getFocusItems(db, userId, scope, focus, now),
      getDailyPublications(db, userId, scope, now, period),
      getSeverityBreakdown(db, userId, scope, now, period),
      getTopVendors(db, userId, scope, now, period),
      getTopCwes(db, userId, scope, now, period),
      getRiskMatrix(db, userId, scope, now, period),
      scope === "mine" ? getTopExposedComponents(db, userId) : Promise.resolve([]),
      scope === "mine" ? getUntriagedAffected(db, userId) : Promise.resolve([]),
      isAdminSession(session) ? getStaleSourceItems(db, now) : Promise.resolve([]),
      getNvdHistorySummary(db, { historyYears: getEnv().SYNC_HISTORY_YEARS, now }),
    ]);

  /** Dashboard URL keeping the current scope / period / focus unless overridden. */
  const dashboardHref = (overrides: { scope?: DashboardScope; period?: DashboardPeriod; focus?: FocusTab }) => {
    const next = { scope, period, focus, ...overrides };
    const qs = new URLSearchParams();
    if (next.scope === "mine") qs.set("scope", "mine");
    if (next.period !== "30d") qs.set("period", next.period);
    if (next.focus !== "p1") qs.set("focus", next.focus);
    const s = qs.toString();
    return s ? `/dashboard?${s}` : "/dashboard";
  };
  const mineQuery = scope === "mine" ? "&mine=1" : "";
  const from = periodStart(period, now).toISOString().slice(0, 10);
  const periodQuery = `from=${from}${mineQuery}`;
  const periodLabel = t(`periods.${period}`);
  const weekly = DASHBOARD_PERIODS[period].bucket === "week";
  const monthStart = `${now.toISOString().slice(0, 8)}01`;

  return (
    <div className="flex flex-col gap-6">
      <StaleSourcesAlert sources={staleSources} showLink />
      {!backfill.isComplete && (
        <p
          className="flex items-start gap-2 rounded-lg bg-muted px-4 py-2.5 text-sm text-muted-foreground"
          role="status"
        >
          <HistoryIcon className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
          <span>
            {backfill.coveredFrom
              ? t("backfill", { date: formatDate(backfill.coveredFrom, locale) })
              : t("backfillStarting")}
          </span>
        </p>
      )}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-semibold">{t("title")}</h1>
          <p className="text-sm text-muted-foreground">{t(`intro.${scope}`)}</p>
        </div>
        <LinkTabs
          label={t("scope.label")}
          items={[
            { href: dashboardHref({ scope: "all" }), label: t("scope.all"), isActive: scope === "all" },
            { href: dashboardHref({ scope: "mine" }), label: t("scope.mine"), isActive: scope === "mine" },
          ]}
        />
      </div>

      {todo.total > 0 ? (
        <section
          aria-labelledby="todo-title"
          className={cn(
            "flex flex-col gap-3 rounded-xl bg-card p-4 ring-1 ring-foreground/10 sm:flex-row sm:items-center sm:justify-between",
            priorityStripe(todo.urgent > 0 ? 1 : 2),
          )}
        >
          <div className="flex items-start gap-3">
            <InboxIcon className="mt-0.5 size-5 shrink-0 text-muted-foreground" aria-hidden="true" />
            <div>
              <h2 id="todo-title" className="font-semibold">
                {t("todo.count", { count: todo.total })}
              </h2>
              <p className="text-sm text-muted-foreground">
                {t("todo.detail", { urgent: todo.urgent, kev: todo.kev })}
              </p>
            </div>
          </div>
          <Link href={`${dashboardHref({ scope: "mine" })}#untriaged`} className={buttonVariants({ size: "sm" })}>
            {t("todo.open")}
          </Link>
        </section>
      ) : (
        <p className="flex items-center gap-2 text-sm text-muted-foreground">
          <CircleCheckIcon className="size-4 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
          {t("todo.none")}
        </p>
      )}

      <section aria-labelledby="kpi-title" className="flex flex-col gap-3">
        <h2 id="kpi-title" className="sr-only">
          {t("kpi.title")}
        </h2>
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <StatTile
            label={t("kpi.last24h")}
            value={stats.last24h}
            delta={{ reference: stats.prev24h, label: t("kpi.last24hDelta") }}
            href={`/explorer?sort=published_desc${mineQuery}`}
          />
          <StatTile
            label={t("kpi.month")}
            value={stats.monthToDate}
            delta={{ reference: stats.prevMonthToDate, label: t("kpi.monthDelta") }}
            href={`/explorer?from=${monthStart}&sort=published_desc${mineQuery}`}
          />
          <StatTile
            label={t(`kpi.urgent.${scope}`)}
            value={stats.openP1P2}
            hint={`P1 ${num(stats.p1)} · P2 ${num(stats.p2)}${scope === "all" ? ` · ${t("kpi.noMalware")}` : ""}`}
            href={`/explorer?priority=1,2&sort=priority${mineQuery}`}
            tone="critical"
          />
          <StatTile
            label={t("kpi.kev")}
            value={stats.kev30d}
            hint={
              scope === "mine"
                ? `${t("kpi.kevOverdue", { count: stats.kevOverdue })} · ${t("kpi.kevDueSoon", { count: stats.kevDueSoon })}`
                : `${t("kpi.kevDueSoon", { count: stats.kevDueSoon })} · ${t("kpi.kevTotal", { count: stats.kevTotal })}`
            }
            href={`/explorer?kev=1&sort=modified_desc${mineQuery}`}
            tone="serious"
          />
        </div>
      </section>

      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="flex flex-col gap-1">
            <CardTitle>
              <h2>{t("focus.title")}</h2>
            </CardTitle>
            <CardDescription>{t(`focus.tabs.${focus}.${scope}`)}</CardDescription>
          </div>
          <LinkTabs
            label={t("focus.tabsLabel")}
            scroll={false}
            items={FOCUS_TABS.map((tab) => ({
              href: dashboardHref({ focus: tab }),
              label: t(`focus.tabs.${tab}.label`),
              isActive: tab === focus,
            }))}
          />
        </CardHeader>
        <CardContent>
          {focusItems.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("focus.empty")}</p>
          ) : (
            <ul className="flex flex-col gap-2">
              {focusItems.map((item) => (
                <FocusCard
                  key={item.id}
                  item={item}
                  showDue={focus === "kev" || focus === "p1"}
                  now={now}
                  maxOverdueDays={scope === "all" ? 30 : undefined}
                />
              ))}
            </ul>
          )}
        </CardContent>
        <CardFooter className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
          <span>{t(`focus.footer.${scope}`)}</span>
          <Link
            href={`/explorer?${FOCUS_EXPLORER[focus]}${mineQuery}`}
            className={buttonVariants({ variant: "outline", size: "sm" })}
          >
            {t("focus.openInExplorer")}
          </Link>
        </CardFooter>
      </Card>

      {scope === "mine" && (
        <div className="grid gap-4 lg:grid-cols-[1fr_2fr]">
          <Card>
            <CardHeader>
              <CardTitle>{t("exposed.title")}</CardTitle>
              <CardDescription>{t("exposed.description")}</CardDescription>
            </CardHeader>
            <CardContent>
              {top.length === 0 ? (
                <p className="text-sm text-muted-foreground">{t("exposed.empty")}</p>
              ) : (
                <ul className="flex flex-col divide-y">
                  {top.map((c) => (
                    <li
                      key={c.componentId}
                      className="flex items-start justify-between gap-3 py-2 first:pt-0 last:pb-0"
                    >
                      <div className="min-w-0">
                        <Link
                          href={`/projects/${c.projectId}?view=components#component-${c.componentId}`}
                          className="block truncate font-mono text-sm hover:underline"
                        >
                          {componentLabel(c)}
                        </Link>
                        <span className="text-xs text-muted-foreground">{c.projectName}</span>
                      </div>
                      <div className="shrink-0 text-right text-sm tabular-nums">
                        <div className="font-medium">{c.open}</div>
                        <div className="text-xs text-muted-foreground">{t("exposed.urgent", { count: c.urgent })}</div>
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </CardContent>
          </Card>
          <Card id="untriaged" className="scroll-mt-20">
            <CardHeader>
              <CardTitle>{t("untriaged.title")}</CardTitle>
              <CardDescription>{t("untriaged.description")}</CardDescription>
            </CardHeader>
            <CardContent>
              {untriaged.length === 0 ? (
                <p className="text-sm text-muted-foreground">{t("untriaged.empty")}</p>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-0">{t("priority")}</TableHead>
                      <TableHead>{t("vulnerability")}</TableHead>
                      <TableHead>{t("untriaged.component")}</TableHead>
                      <TableHead className="hidden md:table-cell">{t("untriaged.firstMatched")}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {untriaged.map((u) => (
                      <TableRow key={`${u.vulnId}-${u.componentId}`} className="relative">
                        <TableCell className={cn("align-top", priorityStripe(u.priority))}>
                          <PriorityBadge priority={u.priority} />
                        </TableCell>
                        <TableCell className="align-top">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <VulnLink id={u.vulnId} className="font-semibold" />
                            <SeverityBadge severity={u.severity} />
                          </div>
                        </TableCell>
                        <TableCell className="max-w-56 align-top xl:max-w-md">
                          <Link
                            href={`/projects/${u.projectId}?view=components#component-${u.componentId}`}
                            className="relative z-10 block truncate font-mono text-xs hover:underline"
                          >
                            {componentLabel(u)}
                          </Link>
                          <span className="text-xs text-muted-foreground">{u.projectName}</span>
                        </TableCell>
                        <TableCell className="hidden align-top text-xs whitespace-nowrap text-muted-foreground md:table-cell">
                          {formatDate(u.firstMatchedAt, locale)}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </div>
      )}

      <div className="flex flex-wrap items-center gap-3">
        <h2 className="text-lg font-semibold">{t("trends")}</h2>
        <LinkTabs
          label={t("periodLabel")}
          scroll={false}
          items={(Object.keys(DASHBOARD_PERIODS) as DashboardPeriod[]).map((p) => ({
            href: dashboardHref({ period: p }),
            label: t(`periods.${p}`),
            isActive: p === period,
          }))}
        />
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t(weekly ? "publications.titleWeekly" : "publications.titleDaily")}</CardTitle>
          <CardDescription>{t("publications.description", { period: periodLabel })}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <PublicationsChart data={daily} weekly={weekly} />
          <details className="text-sm">
            <summary className="cursor-pointer text-muted-foreground hover:text-foreground">{t("showTable")}</summary>
            <Table className="mt-2">
              <caption className="sr-only">
                {t(weekly ? "publications.titleWeekly" : "publications.titleDaily")}
              </caption>
              <TableHeader>
                <TableRow>
                  <TableHead>{t(weekly ? "publications.weekOf" : "publications.day")}</TableHead>
                  {(["critical", "high", "medium", "low", "unknown"] as const).map((s) => (
                    <TableHead key={s} className="text-right">
                      {tl(`severity.${s}`)}
                    </TableHead>
                  ))}
                  <TableHead className="text-right">{t("publications.total")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {[...daily].reverse().map((p) => (
                  <TableRow key={p.day}>
                    <TableCell>{formatDate(p.day, locale)}</TableCell>
                    <TableCell className="text-right tabular-nums">{p.critical}</TableCell>
                    <TableCell className="text-right tabular-nums">{p.high}</TableCell>
                    <TableCell className="text-right tabular-nums">{p.medium}</TableCell>
                    <TableCell className="text-right tabular-nums">{p.low}</TableCell>
                    <TableCell className="text-right tabular-nums">{p.unknown}</TableCell>
                    <TableCell className="text-right font-medium tabular-nums">
                      {p.critical + p.high + p.medium + p.low + p.unknown}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </details>
        </CardContent>
      </Card>

      <div className="grid gap-4 lg:grid-cols-[1fr_2fr]">
        <Card>
          <CardHeader>
            <CardTitle>{t("severity.title")}</CardTitle>
            <CardDescription>
              {scope === "mine" ? t("severity.mine") : t("publishedOver", { period: periodLabel })} · {t("clickToList")}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <SeverityBars
              data={breakdown}
              hrefFor={(severity) =>
                `/explorer?severity=${severity}&sort=published_desc${scope === "mine" ? mineQuery : `&${periodQuery}`}`
              }
            />
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>{t("risk.title")}</CardTitle>
            <CardDescription>{t("risk.description", { count: risk.length, period: periodLabel })}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            {risk.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t("risk.empty")}</p>
            ) : (
              <RiskMatrix points={risk} />
            )}
            {risk.length > 0 && (
              <details className="text-sm">
                <summary className="cursor-pointer text-muted-foreground hover:text-foreground">
                  {t("showTable")}
                </summary>
                <Table className="mt-2">
                  <caption className="sr-only">{t("risk.title")}</caption>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("vulnerability")}</TableHead>
                      <TableHead className="text-right">CVSS</TableHead>
                      <TableHead className="text-right">EPSS</TableHead>
                      <TableHead>KEV</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {risk.map((r) => (
                      <TableRow key={r.id} className="relative">
                        <TableCell>
                          <VulnLink id={r.id} className="font-normal" />
                        </TableCell>
                        <TableCell className="text-right tabular-nums">{r.cvss.toFixed(1)}</TableCell>
                        <TableCell className="text-right tabular-nums">{formatPercent(r.epss, locale)}</TableCell>
                        <TableCell>{t(r.isKev ? "yes" : "no")}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </details>
            )}
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>{t("vendors.title")}</CardTitle>
            <CardDescription>
              {t("publishedOver", { period: periodLabel })} · {t("clickToList")}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <RankedBars
              empty={t("vendors.empty")}
              items={vendors.map((v) => ({
                key: v.value,
                label: v.value,
                count: v.count,
                href: `/explorer?vendor=${encodeURIComponent(v.value)}&sort=published_desc&${periodQuery}`,
              }))}
            />
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>{t("cwes.title")}</CardTitle>
            <CardDescription>
              {t(scope === "all" ? "cwes.descriptionAll" : "cwes.description", { period: periodLabel })} ·{" "}
              {t("clickToList")}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <RankedBars
              empty={t("cwes.empty")}
              items={cwes.map((c) => ({
                key: c.value,
                label: c.value,
                detail: cweName(c.value, locale),
                count: c.count,
                href: `/explorer?cwe=${encodeURIComponent(c.value)}&sort=published_desc&${periodQuery}`,
              }))}
            />
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

import type { Metadata } from "next";
import { useLocale, useTranslations } from "next-intl";
import { getLocale, getTranslations } from "next-intl/server";
import {
  AlertCircleIcon,
  CheckCircle2Icon,
  CircleDashedIcon,
  CircleSlashIcon,
  LoaderIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { StaleSourcesAlert } from "@/components/admin/stale-sources-alert";
import { ActionForm, SubmitButton } from "@/components/app-shell/forms";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { requireAdmin } from "@/lib/auth/guards";
import { getDb } from "@/lib/db/client";
import { getEnv } from "@/lib/env";
import { formatDate, formatDateTime, formatNumber } from "@/lib/format";
import { CVE5_RECENT_DAYS, getSyncOverview, MAINTENANCE_JOBS, type SyncOverview } from "@/lib/queries/sync";
import { readWorkerConfig, type WorkerConfig } from "@/lib/sync/worker-config";
import { cn } from "@/lib/utils";
import { rerunJobAction } from "./actions";

export async function generateMetadata(): Promise<Metadata> {
  return { title: (await getTranslations("admin.nav"))("sync") };
}

const STATUS = {
  idle: { icon: CircleDashedIcon, className: "text-muted-foreground" },
  running: { icon: LoaderIcon, className: "text-sky-700 dark:text-sky-400" },
  ok: { icon: CheckCircle2Icon, className: "text-emerald-700 dark:text-emerald-400" },
  partial: { icon: TriangleAlertIcon, className: "text-amber-700 dark:text-amber-400" },
  error: { icon: AlertCircleIcon, className: "text-destructive" },
} as const;

type RunStatus = keyof typeof STATUS;

function isRunStatus(status: string): status is RunStatus {
  return Object.hasOwn(STATUS, status);
}

function StatusLabel({ status }: { status: string }) {
  const t = useTranslations("admin.sync.status");
  const key = isRunStatus(status) ? status : "idle";
  const s = STATUS[key];
  const Icon = s.icon;
  return (
    <span className={`inline-flex items-center gap-1 text-sm font-medium ${s.className}`}>
      <Icon className="size-4" aria-hidden="true" />
      {t(key)}
    </span>
  );
}

/** Decorative bar next to a textual "x / y" value. */
function Bar({ value, max }: { value: number; max: number }) {
  const ratio = max > 0 ? Math.min(1, value / max) : 0;
  return (
    <span className="block h-2 w-full overflow-hidden rounded-sm bg-muted" aria-hidden="true">
      <span
        className="block h-full rounded-r-[4px] bg-[#257de0] dark:bg-[#338ced]"
        style={{ width: `${ratio * 100}%` }}
      />
    </span>
  );
}

type HistoryStatus = "done" | "running" | "pending";

/** One source of the "first sync" card: status, covered share and what remains. */
function HistoryRow({
  label,
  status,
  ratio,
  children,
}: {
  label: string;
  status: HistoryStatus;
  ratio: number;
  children: React.ReactNode;
}) {
  const t = useTranslations("admin.sync");
  return (
    <li className="flex flex-col gap-1.5">
      <div className="flex items-center justify-between gap-2">
        <span className="text-sm font-medium">{label}</span>
        <Badge variant={status === "done" ? "secondary" : "outline"}>{t(`backfill.${status}`)}</Badge>
      </div>
      <Bar value={ratio} max={1} />
      <div className="text-xs text-muted-foreground">{children}</div>
    </li>
  );
}

/** Progress of a tiered history (NVD, GitHub Advisories) in words. */
function TieredHistoryText({ progress, extra }: { progress: SyncOverview["history"]["nvd"]; extra?: string }) {
  const t = useTranslations("admin.sync.history");
  const locale = useLocale();
  const limit = formatDate(progress.limit, locale);
  if (progress.isComplete) return <>{t("complete", { limit })}</>;
  return (
    <>
      {progress.coveredFrom
        ? t("coveredSince", { date: formatDate(progress.coveredFrom, locale), limit })
        : t("firstTier", { limit })}
      {extra && <> · {extra}</>}
    </>
  );
}

/** CVE List V5 steps: daily deltas of the last 7 then 30 days, then the full archive. */
function Cve5Steps({ cve5 }: { cve5: NonNullable<SyncOverview["history"]["cve5"]> }) {
  const t = useTranslations("admin.sync.history");
  const locale = useLocale();
  const steps: Array<{ key: string; label: string; isDone: boolean }> = [
    ...CVE5_RECENT_DAYS.map((days) => ({
      key: `d${days}`,
      label: t("cve5Recent", { days }),
      isDone: cve5.recentDays >= days,
    })),
    {
      key: "archive",
      label: cve5.baseline
        ? t("cve5Archive", {
            date: formatDate(cve5.baseline.date, locale),
            processed: formatNumber(cve5.baseline.processed, locale),
          })
        : t("cve5ArchivePending"),
      isDone: cve5.isComplete,
    },
  ];
  const current = steps.findIndex((step) => !step.isDone);
  return (
    <ol className="flex flex-col gap-0.5">
      {steps.map((step, index) => {
        const Icon = step.isDone ? CheckCircle2Icon : index === current ? LoaderIcon : CircleDashedIcon;
        return (
          <li key={step.key} className="flex items-center gap-1.5">
            <Icon
              className={cn("size-3.5 shrink-0", step.isDone && "text-emerald-600 dark:text-emerald-400")}
              aria-hidden="true"
            />
            <span className="sr-only">
              {t(step.isDone ? "stepDone" : index === current ? "stepCurrent" : "stepPending")} :{" "}
            </span>
            {step.label}
          </li>
        );
      })}
    </ol>
  );
}

/** True when a source's last error looks like a rejected credential (HTTP 401/403). */
function looksLikeAuthError(error: string | null | undefined): boolean {
  return Boolean(error && /\b(401|403)\b/.test(error));
}

type CredentialState = "ok" | "missing" | "rejected" | "unknown";

const CREDENTIAL_STATE = {
  ok: { icon: CheckCircle2Icon, className: "text-emerald-700 dark:text-emerald-400" },
  missing: { icon: CircleSlashIcon, className: "text-amber-700 dark:text-amber-400" },
  rejected: { icon: AlertCircleIcon, className: "text-destructive" },
  unknown: { icon: CircleDashedIcon, className: "text-muted-foreground" },
} as const;

function credentialState(present: boolean | undefined, lastError: string | null | undefined): CredentialState {
  if (present === undefined) return "unknown";
  if (!present) return "missing";
  return looksLikeAuthError(lastError) ? "rejected" : "ok";
}

/** Worker-reported credentials (presence only: values never leave the worker). */
function CredentialsCard({
  config,
  nvdError,
  ghsaError,
}: {
  config: WorkerConfig | null;
  nvdError: string | null | undefined;
  ghsaError: string | null | undefined;
}) {
  const t = useTranslations("admin.sync.worker");
  const locale = useLocale();
  const rows = [
    {
      key: "nvd",
      variable: "NVD_API_KEY",
      isPresent: config?.nvdApiKey,
      state: credentialState(config?.nvdApiKey, nvdError),
    },
    {
      key: "github",
      variable: "GITHUB_TOKEN",
      isPresent: config?.githubToken,
      state: credentialState(config?.githubToken, ghsaError),
    },
    { key: "smtp", variable: "SMTP_HOST", isPresent: config?.smtp, state: credentialState(config?.smtp, null) },
  ] as const;
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("title")}</CardTitle>
        <CardDescription>
          {config ? t("declared", { date: formatDateTime(config.startedAt, locale) }) : t("undeclared")}
          {config?.syncDisabled && ` ${t("syncDisabled")}`}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t("columns.item")}</TableHead>
              <TableHead>{t("columns.state")}</TableHead>
              <TableHead className="hidden md:table-cell">{t("columns.effect")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((r) => {
              const st = CREDENTIAL_STATE[r.state];
              const Icon = st.icon;
              return (
                <TableRow key={r.variable}>
                  <TableCell className="align-top">
                    <div className="font-medium">{t(`items.${r.key}.name`)}</div>
                    <code className="text-xs text-muted-foreground">{r.variable}</code>
                  </TableCell>
                  <TableCell className="align-top">
                    <span className={`inline-flex items-center gap-1 text-sm font-medium ${st.className}`}>
                      <Icon className="size-4" aria-hidden="true" />
                      {t(`states.${r.state}`)}
                    </span>
                    {r.state === "rejected" && (
                      <p className="mt-1 text-xs text-muted-foreground">{t("rejectedHint")}</p>
                    )}
                  </TableCell>
                  <TableCell className="hidden align-top text-sm whitespace-normal text-muted-foreground md:table-cell">
                    {t(r.isPresent ? `items.${r.key}.present` : `items.${r.key}.missing`)}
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

/** Source health, first-sync history progress and manual re-runs (admin only). */
export default async function AdminSyncPage() {
  await requireAdmin();
  const [overview, workerConfig, t, locale] = await Promise.all([
    getSyncOverview(getDb(), { historyYears: getEnv().SYNC_HISTORY_YEARS }),
    readWorkerConfig(getDb()),
    getTranslations("admin.sync"),
    getLocale(),
  ]);
  const { nvd, ghsa, cve5 } = overview.history;
  const tieredStatus = (p: { isComplete: boolean; isStarted: boolean }): HistoryStatus =>
    p.isComplete ? "done" : p.isStarted ? "running" : "pending";
  const staleSources = overview.sources.flatMap((s) =>
    s.freshness?.isStale ? [{ label: s.label, thresholdHours: s.freshness.thresholdHours }] : [],
  );

  return (
    <div className="flex flex-col gap-6">
      <StaleSourcesAlert sources={staleSources} />
      <CredentialsCard
        config={workerConfig}
        nvdError={overview.sources.find((x) => x.source === "nvd")?.state?.lastError}
        ghsaError={overview.sources.find((x) => x.source === "ghsa")?.state?.lastError}
      />
      <Card>
        <CardHeader>
          <CardTitle>{t("sources.title")}</CardTitle>
          <CardDescription>{t("sources.description")}</CardDescription>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("sources.columns.source")}</TableHead>
                <TableHead>{t("sources.columns.status")}</TableHead>
                <TableHead className="hidden md:table-cell">{t("sources.columns.lastSuccess")}</TableHead>
                <TableHead className="hidden md:table-cell">{t("sources.columns.lastRun")}</TableHead>
                <TableHead className="text-right">{t("sources.columns.rerun")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {overview.sources.map((s) => (
                <TableRow key={s.source}>
                  <TableCell className="align-top font-medium">{s.label}</TableCell>
                  <TableCell className="max-w-72 align-top whitespace-normal xl:max-w-2xl">
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusLabel status={s.state?.status ?? "idle"} />
                      {s.freshness?.isStale && (
                        <Badge
                          variant="outline"
                          className="border-amber-400 text-amber-800 dark:border-amber-700 dark:text-amber-300"
                          title={t("sources.staleTitle", { hours: s.freshness.thresholdHours })}
                        >
                          {t("sources.stale")}
                        </Badge>
                      )}
                    </div>
                    {s.state?.lastError && (
                      <p className="mt-1 line-clamp-3 font-mono text-xs break-all text-destructive">
                        {s.state.lastError}
                      </p>
                    )}
                    <div className="mt-1 text-xs text-muted-foreground md:hidden">
                      {t("sources.lastSuccessShort", { date: formatDateTime(s.state?.lastSuccessAt, locale) })}
                    </div>
                  </TableCell>
                  <TableCell className="hidden align-top md:table-cell">
                    {formatDateTime(s.state?.lastSuccessAt, locale)}
                  </TableCell>
                  <TableCell className="hidden align-top text-xs md:table-cell">
                    {s.lastRun ? (
                      <>
                        <div>
                          {s.lastRun.job} · {formatDateTime(s.lastRun.startedAt, locale)}
                        </div>
                        <div className="text-muted-foreground">
                          {isRunStatus(s.lastRun.status) ? t(`status.${s.lastRun.status}`) : s.lastRun.status} ·{" "}
                          {t("sources.items", { count: s.lastRun.itemsProcessed })}
                        </div>
                      </>
                    ) : (
                      "—"
                    )}
                  </TableCell>
                  <TableCell className="align-top">
                    <div className="flex flex-col items-end gap-1">
                      {s.jobs.map((job) => (
                        <ActionForm
                          key={job.queue}
                          action={rerunJobAction.bind(null, job.queue)}
                          className="flex flex-col items-end"
                          messageClassName="text-xs"
                        >
                          <SubmitButton variant="outline" size="sm" pendingLabel={t("sending")} title={job.queue}>
                            {t(`jobs.${job.kind}`)}
                          </SubmitButton>
                        </ActionForm>
                      ))}
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <div className="grid gap-4 md:grid-cols-3">
        <Card className="md:col-span-2">
          <CardHeader>
            <CardTitle>{t("history.title")}</CardTitle>
            <CardDescription>{t("history.description", { years: getEnv().SYNC_HISTORY_YEARS })}</CardDescription>
          </CardHeader>
          <CardContent>
            <ul className="flex flex-col gap-4">
              <HistoryRow label="NVD" status={tieredStatus(nvd)} ratio={nvd.ratio}>
                <TieredHistoryText progress={nvd} />
              </HistoryRow>
              <HistoryRow label="GitHub Advisories" status={tieredStatus(ghsa)} ratio={ghsa.ratio}>
                <TieredHistoryText
                  progress={ghsa}
                  extra={ghsa.type ? t("history.ghsaType", { type: t(`history.ghsaTypes.${ghsa.type}`) }) : undefined}
                />
              </HistoryRow>
              <HistoryRow
                label="CVE List V5"
                status={cve5?.isComplete ? "done" : cve5 ? "running" : "pending"}
                ratio={
                  cve5?.isComplete
                    ? 1
                    : cve5
                      ? CVE5_RECENT_DAYS.filter((days) => cve5.recentDays >= days).length /
                        (CVE5_RECENT_DAYS.length + 1)
                      : 0
                }
              >
                {cve5 ? <Cve5Steps cve5={cve5} /> : t("backfill.pending")}
              </HistoryRow>
            </ul>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>{t("osv.title")}</CardTitle>
            <CardDescription>{t("osv.description")}</CardDescription>
          </CardHeader>
          <CardContent className="text-sm">
            {overview.osvFolders.length === 0 ? (
              <p className="text-muted-foreground">{t("osv.empty")}</p>
            ) : (
              <ul className="flex flex-col gap-2">
                {overview.osvFolders.map((f) => (
                  <li key={f.folder}>
                    <div className="flex justify-between gap-2">
                      <span className="font-medium">{f.folder}</span>
                      <span className="text-xs text-muted-foreground">{formatDateTime(f.modified, locale)}</span>
                    </div>
                    <div className="text-xs text-muted-foreground">{f.ecosystems.join(", ") || "—"}</div>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("maintenance.title")}</CardTitle>
        </CardHeader>
        <CardContent>
          <ul className="flex flex-col gap-3">
            {MAINTENANCE_JOBS.map((job) => (
              <li key={job.queue} className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="text-sm font-medium">{t(`maintenance.${job.key}.label`)}</div>
                  <div className="text-xs text-muted-foreground">{t(`maintenance.${job.key}.description`)}</div>
                </div>
                <ActionForm
                  action={rerunJobAction.bind(null, job.queue)}
                  className="flex flex-col items-end"
                  messageClassName="text-xs"
                >
                  <SubmitButton variant="outline" size="sm" pendingLabel={t("sending")}>
                    {t("maintenance.run")}
                  </SubmitButton>
                </ActionForm>
              </li>
            ))}
          </ul>
        </CardContent>
      </Card>
    </div>
  );
}

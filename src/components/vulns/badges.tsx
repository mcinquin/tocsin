import { FlameIcon, SkullIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { Badge } from "@/components/ui/badge";
import type { TriageStatus } from "@/lib/db/schema/app";
import { PRIORITIES, SEVERITIES, type Priority, type Severity } from "@/lib/queries/labels";
import { cn } from "@/lib/utils";

/*
 * Status-like badges. Colour is never the only carrier: every badge shows its text label.
 * What calls for action (critical / high severity, P1 / P2) is a solid fill with white text;
 * the rest is tinted. Every pair keeps WCAG AA contrast in both themes.
 */

const SEVERITY_CLASSES: Record<Severity, string> = {
  critical: "border-transparent bg-red-700 text-white dark:bg-red-600",
  high: "border-transparent bg-orange-700 text-white dark:bg-orange-700",
  medium: "bg-amber-50 text-amber-900 border-amber-400 dark:bg-amber-950 dark:text-amber-200 dark:border-amber-700",
  low: "bg-sky-50 text-sky-900 border-sky-300 dark:bg-sky-950 dark:text-sky-200 dark:border-sky-800",
  none: "bg-muted text-muted-foreground border-border",
  unknown: "bg-muted text-muted-foreground border-border",
};

/** Qualitative severity, optionally with the CVSS score. */
export function SeverityBadge({
  severity,
  score,
  className,
}: {
  severity: string;
  score?: number | null;
  className?: string;
}) {
  const t = useTranslations("labels.severity");
  const key = (SEVERITIES as readonly string[]).includes(severity) ? (severity as Severity) : "unknown";
  return (
    <Badge variant="outline" className={cn(SEVERITY_CLASSES[key], className)}>
      {t(key)}
      {score !== undefined && score !== null && <span className="tabular-nums">{score.toFixed(1)}</span>}
    </Badge>
  );
}

const PRIORITY_CLASSES: Record<Priority, string> = {
  0: "bg-muted text-muted-foreground line-through",
  1: "border-transparent bg-red-700 font-semibold text-white dark:bg-red-600",
  2: "border-transparent bg-orange-700 font-semibold text-white dark:bg-orange-700",
  3: "bg-amber-50 text-amber-900 border-amber-400 dark:bg-amber-950 dark:text-amber-200 dark:border-amber-700",
  4: "bg-transparent text-muted-foreground border-border",
};

const PRIORITY_STRIPES: Record<Priority, string> = {
  0: "",
  1: "shadow-[inset_4px_0_0_var(--color-red-600)]",
  2: "shadow-[inset_4px_0_0_var(--color-orange-500)]",
  3: "shadow-[inset_4px_0_0_var(--color-amber-400)]",
  4: "",
};

/**
 * Coloured bar on the left edge of a row or card, by priority (P1 red, P2 orange, P3 amber),
 * so urgent items stand out while scanning a list. Decorative: the priority badge carries it.
 * On a table, put it on the first cell.
 */
export function priorityStripe(priority: number): string {
  return (PRIORITIES as readonly number[]).includes(priority) ? PRIORITY_STRIPES[priority as Priority] : "";
}

/** Patch priority P0–P4 (short label; the long label is in `title` and for screen readers). */
export function PriorityBadge({
  priority,
  long = false,
  className,
}: {
  priority: number;
  long?: boolean;
  className?: string;
}) {
  const t = useTranslations("labels.priority");
  const key = (PRIORITIES as readonly number[]).includes(priority) ? (priority as Priority) : 4;
  const label = t(String(key) as `${Priority}`);
  return (
    <Badge variant="outline" className={cn(PRIORITY_CLASSES[key], className)} title={label}>
      {long ? (
        label
      ) : (
        <>
          <span aria-hidden="true">P{key}</span>
          <span className="sr-only">{label}</span>
        </>
      )}
    </Badge>
  );
}

/** "Exploited in the wild" marker (CISA KEV). */
export function KevBadge({ ransomware = false }: { ransomware?: boolean }) {
  const t = useTranslations("badges");
  return (
    <Badge
      variant="outline"
      className="border-red-400 bg-red-50 font-medium text-red-900 dark:border-red-700 dark:bg-red-950 dark:text-red-200"
      title={t("kevTitle")}
    >
      <FlameIcon aria-hidden="true" />
      KEV{ransomware ? ` · ${t("ransomware")}` : ""}
    </Badge>
  );
}

/** Malicious package marker. */
export function MalwareBadge() {
  const t = useTranslations("badges");
  return (
    <Badge
      variant="outline"
      className="border-purple-300 bg-purple-50 text-purple-900 dark:border-purple-800 dark:bg-purple-950 dark:text-purple-200"
    >
      <SkullIcon aria-hidden="true" />
      {t("malware")}
    </Badge>
  );
}

/** Vulnerability of an OS release that the distribution already fixed (an upgrade closes it). */
export function DistroFixedBadge() {
  const t = useTranslations("badges");
  return (
    <Badge
      variant="outline"
      className="border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950 dark:text-emerald-200"
    >
      {t("distroFixed")}
    </Badge>
  );
}

/** Triage decision (or "not triaged" when none). */
export function TriageBadge({ status }: { status: TriageStatus | null }) {
  const t = useTranslations();
  if (!status)
    return (
      <Badge variant="outline" className="text-muted-foreground">
        {t("badges.untriaged")}
      </Badge>
    );
  const isClosed = status === "fixed" || status === "accepted" || status === "not_applicable";
  return <Badge variant={isClosed ? "secondary" : "outline"}>{t(`labels.triageStatus.${status}`)}</Badge>;
}

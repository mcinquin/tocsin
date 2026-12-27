import { TrendingUpIcon } from "lucide-react";
import { useLocale, useTranslations } from "next-intl";
import { KevBadge, MalwareBadge, PriorityBadge, SeverityBadge, priorityStripe } from "@/components/vulns/badges";
import { VulnLink } from "@/components/vulns/vuln-link";
import type { FocusItem } from "@/lib/queries/dashboard";
import { daysUntil, formatDate, formatPercent } from "@/lib/format";
import { cn } from "@/lib/utils";

/** Product label stored CPE-style (`red_hat › enterprise_linux`) made readable. */
const readable = (label: string) => label.replaceAll("_", " ");

/**
 * One row of the "look at first" list: priority stripe and badges, summary, then affected product,
 * CISA due date, EPSS and publication date on the right (below on small screens).
 */
export function FocusCard({
  item,
  showDue,
  now,
  maxOverdueDays,
}: {
  item: FocusItem;
  showDue: boolean;
  now: Date;
  /** Hide due dates passed for longer (catalogue view). */ maxOverdueDays?: number;
}) {
  const t = useTranslations("dashboard.focus");
  const locale = useLocale();
  const daysLeft = showDue && item.kevDueAt ? daysUntil(item.kevDueAt, now) : null;
  const due =
    daysLeft !== null && (maxOverdueDays === undefined || -daysLeft <= maxOverdueDays)
      ? {
          text:
            daysLeft === 0
              ? t("dueToday")
              : daysLeft > 0
                ? t("dueIn", { count: daysLeft })
                : t("overdue", { count: -daysLeft }),
          isOverdue: daysLeft < 0,
        }
      : null;
  const rising = item.epssDelta7d !== null && item.epssDelta7d >= 0.05;
  return (
    <li
      className={cn(
        "relative grid min-w-0 gap-x-6 gap-y-2 rounded-lg py-3 pr-3 pl-4 ring-1 ring-foreground/10 transition-colors focus-within:ring-2 focus-within:ring-ring hover:bg-muted/50 md:grid-cols-[minmax(0,1fr)_auto]",
        priorityStripe(item.priority),
      )}
    >
      <div className="flex min-w-0 flex-col gap-1">
        <div className="flex flex-wrap items-center gap-1.5">
          <PriorityBadge priority={item.priority} />
          {/* The whole row opens the vulnerability (stretched link). */}
          <VulnLink id={item.id} className="text-sm font-semibold hover:no-underline focus-visible:outline-none" />
          <SeverityBadge severity={item.severity} score={item.cvssScore} />
          {item.isKev && <KevBadge ransomware={item.kevRansomware} />}
          {item.kind === "malware" && <MalwareBadge />}
          {rising && (
            <span className="inline-flex items-center gap-0.5 text-xs font-medium text-amber-700 dark:text-amber-400">
              <TrendingUpIcon className="size-3.5" aria-hidden="true" />+{formatPercent(item.epssDelta7d, locale)}
              <span className="sr-only"> {t("epssRise")}</span>
            </span>
          )}
        </div>
        <p className="line-clamp-2 text-sm text-muted-foreground md:line-clamp-1">
          {item.description ?? item.title ?? t("noDescription")}
        </p>
      </div>
      <div className="flex min-w-0 flex-wrap items-center gap-x-4 gap-y-1 text-xs tabular-nums md:flex-col md:items-end md:justify-center">
        <span
          className={cn("max-w-full truncate md:max-w-72", item.affected ? "font-medium" : "text-muted-foreground")}
        >
          {item.affected ? readable(item.affected) : t("noProduct")}
        </span>
        <span className="flex shrink-0 items-center gap-3 whitespace-nowrap">
          {due && (
            <span className={cn("font-medium", due.isOverdue ? "text-destructive" : "text-foreground")}>
              {due.text}
            </span>
          )}
          {item.epssScore !== null && <span>EPSS {formatPercent(item.epssScore, locale)}</span>}
          <span className="text-muted-foreground">{formatDate(item.publishedAt, locale)}</span>
        </span>
      </div>
    </li>
  );
}

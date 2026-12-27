"use client";

import { useLocale, useTranslations } from "next-intl";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { formatDay, formatNumber } from "@/lib/format";
import type { DailyPoint } from "@/lib/queries/dashboard";
import type { Severity } from "@/lib/queries/labels";
import { cn } from "@/lib/utils";
import { SEVERITY_FILL, SEVERITY_VARS_CLASS, STACK_ORDER } from "./severity-colors";

interface TooltipEntry {
  dataKey?: string | number;
  value?: number | string;
  color?: string;
}

/** Hover card: day, total and per-severity counts in text inks (swatch carries identity). */
function DayTooltip({
  active,
  payload,
  label,
  weekly,
}: {
  active?: boolean;
  payload?: TooltipEntry[];
  label?: string | number;
  weekly?: boolean;
}) {
  const t = useTranslations();
  const locale = useLocale();
  if (!active || !payload?.length) return null;
  const total = payload.reduce((sum, p) => sum + Number(p.value ?? 0), 0);
  const day = formatDay(String(label), locale);
  return (
    <div className="rounded-lg border bg-popover px-3 py-2 text-xs text-popover-foreground shadow-md">
      <div className="mb-1 font-medium">
        {weekly ? t("charts.weekOf", { day }) : day} · {t("charts.publications", { count: total })}
      </div>
      <ul className="flex flex-col gap-0.5">
        {[...payload].reverse().map((p) => (
          <li key={String(p.dataKey)} className="flex items-center gap-2">
            <span className="size-2.5 rounded-sm" style={{ background: p.color }} aria-hidden="true" />
            <span className="flex-1">{t(`labels.severity.${p.dataKey as Severity}`)}</span>
            <span className="tabular-nums">{p.value}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/**
 * Stacked daily publications by severity (30 days). Decorative for assistive tech: the page
 * renders the same numbers as a table right below.
 */
export function PublicationsChart({
  data,
  className,
  weekly = false,
}: {
  data: DailyPoint[];
  className?: string;
  /** Buckets are ISO weeks. */ weekly?: boolean;
}) {
  const t = useTranslations("labels.severity");
  const locale = useLocale();
  return (
    <div className={cn("flex w-full flex-col gap-2 text-xs", SEVERITY_VARS_CLASS, className)} aria-hidden="true">
      {/* HTML legend: Recharts sorts its items alphabetically; severity must read in order. */}
      <ul className="flex flex-wrap gap-x-4 gap-y-1 text-muted-foreground">
        {STACK_ORDER.map((severity) => (
          <li key={severity} className="flex items-center gap-1.5">
            <span className="size-2.5 rounded-sm" style={{ background: SEVERITY_FILL[severity] }} />
            {t(severity)}
          </li>
        ))}
      </ul>
      <div className="h-60 w-full">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: 0 }} barCategoryGap={2}>
            <CartesianGrid vertical={false} stroke="var(--border)" />
            <XAxis
              dataKey="day"
              tickFormatter={(day: string) => formatDay(day, locale)}
              tickLine={false}
              axisLine={{ stroke: "var(--border)" }}
              minTickGap={24}
              tick={{ fill: "var(--muted-foreground)" }}
            />
            <YAxis
              allowDecimals={false}
              tickLine={false}
              axisLine={false}
              tick={{ fill: "var(--muted-foreground)" }}
              width={44}
              tickFormatter={(v: number) => formatNumber(v, locale)}
            />
            <Tooltip content={<DayTooltip weekly={weekly} />} cursor={{ fill: "var(--muted)", opacity: 0.6 }} />
            {STACK_ORDER.map((severity) => (
              <Bar
                key={severity}
                dataKey={severity}
                stackId="sev"
                fill={SEVERITY_FILL[severity]}
                stroke="var(--card)"
                strokeWidth={1}
                isAnimationActive={false}
              />
            ))}
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}

"use client";

import { useLocale, useTranslations } from "next-intl";
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { formatDay, formatPercent } from "@/lib/format";

interface Point {
  date: string;
  score: number;
  percentile: number;
}

function EpssTooltip({ active, payload }: { active?: boolean; payload?: { payload?: Point }[] }) {
  const t = useTranslations("charts");
  const locale = useLocale();
  const point = payload?.[0]?.payload;
  if (!active || !point) return null;
  return (
    <div className="rounded-lg border bg-popover px-3 py-2 text-xs text-popover-foreground shadow-md">
      <div className="font-medium">{formatDay(point.date, locale)}</div>
      <div>{t("epssScore", { value: formatPercent(point.score, locale) })}</div>
      <div className="text-muted-foreground">
        {t("epssPercentile", { value: formatPercent(point.percentile, locale) })}
      </div>
    </div>
  );
}

/** Single-series EPSS score history (decorative: the page provides the table alternative). */
export function EpssChart({ data }: { data: Point[] }) {
  const locale = useLocale();
  return (
    <div className="h-48 w-full text-xs [--epss-line:#257de0] dark:[--epss-line:#338ced]" aria-hidden="true">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: -8 }}>
          <CartesianGrid vertical={false} stroke="var(--border)" />
          <XAxis
            dataKey="date"
            tickFormatter={(day: string) => formatDay(day, locale)}
            tickLine={false}
            axisLine={{ stroke: "var(--border)" }}
            minTickGap={32}
            tick={{ fill: "var(--muted-foreground)" }}
          />
          <YAxis
            tickFormatter={(v: number) => formatPercent(v, locale)}
            domain={[0, "auto"]}
            tickLine={false}
            axisLine={false}
            width={56}
            tick={{ fill: "var(--muted-foreground)" }}
          />
          <Tooltip content={<EpssTooltip />} cursor={{ stroke: "var(--muted-foreground)", strokeDasharray: "3 3" }} />
          <Line
            type="monotone"
            dataKey="score"
            stroke="var(--epss-line)"
            strokeWidth={2}
            dot={false}
            activeDot={{ r: 4 }}
            isAnimationActive={false}
          />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}

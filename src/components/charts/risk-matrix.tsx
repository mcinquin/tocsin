"use client";

import { useRouter } from "next/navigation";
import { useLocale, useTranslations } from "next-intl";
import {
  CartesianGrid,
  Cell,
  ReferenceLine,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
  ZAxis,
} from "recharts";
import type { Locale } from "@/i18n/locales";
import { formatNumber, formatPercent } from "@/lib/format";
import { cn } from "@/lib/utils";
import { SEVERITY_FILL, SEVERITY_VARS_CLASS, severityFromCvss } from "./severity-colors";

export interface RiskMatrixPoint {
  id: string;
  cvss: number;
  epss: number;
  isKev: boolean;
  priority: number;
}

/** Lowest EPSS shown: FIRST publishes 0.00001-ish floors; the log axis cannot show 0. */
const EPSS_FLOOR = 0.0001;
const EPSS_TICKS = [0.0001, 0.001, 0.01, 0.1, 1];
const epssTick = (v: number, locale: Locale) => formatPercent(v, locale, v < 0.01 ? 2 : 0);

/** Severities a CVSS score can map to, in legend order. */
const LEGEND_SEVERITIES = ["critical", "high", "medium", "low"] as const;

interface TooltipPayload {
  payload?: RiskMatrixPoint & { y: number };
}

function PointTooltip({ active, payload }: { active?: boolean; payload?: TooltipPayload[] }) {
  const t = useTranslations();
  const locale = useLocale();
  const point = payload?.[0]?.payload;
  if (!active || !point) return null;
  return (
    <div className="rounded-lg border bg-popover px-3 py-2 text-xs text-popover-foreground shadow-md">
      <div className="font-mono font-medium">{point.id}</div>
      <div className="tabular-nums">
        CVSS {formatNumber(point.cvss, locale, { minimumFractionDigits: 1, maximumFractionDigits: 1 })} · EPSS{" "}
        {formatPercent(point.epss, locale, 2)}
      </div>
      <div className="text-muted-foreground">
        {t(`labels.severity.${severityFromCvss(point.cvss)}`)} · P{point.priority}
        {point.isKev ? ` · ${t("charts.inKev").toLowerCase()}` : ""} · {t("charts.clickToOpen")}
      </div>
    </div>
  );
}

/**
 * CVSS (impact) × EPSS (exploitation likelihood, log scale) scatter. The top-right quadrant
 * (CVSS ≥ 7, EPSS ≥ 10 %) is where to look first. Decorative for assistive tech: the page renders
 * the same points as a table.
 */
export function RiskMatrix({ points, className }: { points: RiskMatrixPoint[]; className?: string }) {
  const router = useRouter();
  const t = useTranslations();
  const locale = useLocale();
  const toDatum = (p: RiskMatrixPoint) => ({ ...p, y: Math.max(EPSS_FLOOR, p.epss) });
  const kev = points.filter((p) => p.isKev).map(toDatum);
  const others = points.filter((p) => !p.isKev).map(toDatum);
  const open = (data: unknown) => {
    const point = data as { id?: unknown; payload?: { id?: unknown } } | null | undefined;
    const id = point?.payload?.id ?? point?.id;
    if (typeof id === "string") router.push(`/vulns/${encodeURIComponent(id)}`);
  };
  return (
    <div className={cn("flex w-full flex-col gap-2 text-xs", SEVERITY_VARS_CLASS, className)} aria-hidden="true">
      {/* Colour = severity (same hues as the badges and the other charts); shape = KEV. */}
      <ul className="flex flex-wrap gap-x-4 gap-y-1 text-muted-foreground">
        {LEGEND_SEVERITIES.map((severity) => (
          <li key={severity} className="flex items-center gap-1.5">
            <span className="size-2.5 rounded-full" style={{ background: SEVERITY_FILL[severity] }} />
            {t(`labels.severity.${severity}`)}
          </li>
        ))}
        <li className="flex items-center gap-1.5">
          <svg viewBox="0 0 12 12" className="size-3">
            <path d="M6 1 11 6 6 11 1 6Z" fill="none" stroke="var(--foreground)" strokeWidth="1.5" />
          </svg>
          {t("charts.inKev")}
        </li>
      </ul>
      <div className="h-72 w-full">
        <ResponsiveContainer width="100%" height="100%">
          <ScatterChart margin={{ top: 8, right: 12, bottom: 16, left: 0 }}>
            <CartesianGrid stroke="var(--border)" />
            <XAxis
              type="number"
              dataKey="cvss"
              name="CVSS"
              domain={[0, 10]}
              ticks={[0, 2, 4, 6, 7, 8, 10]}
              tickLine={false}
              axisLine={{ stroke: "var(--border)" }}
              tick={{ fill: "var(--muted-foreground)" }}
              label={{ value: "CVSS", position: "insideBottom", offset: -10, fill: "var(--muted-foreground)" }}
            />
            <YAxis
              type="number"
              dataKey="y"
              name="EPSS"
              scale="log"
              domain={[EPSS_FLOOR, 1]}
              ticks={EPSS_TICKS}
              allowDataOverflow
              tickFormatter={(v: number) => epssTick(v, locale)}
              tickLine={false}
              axisLine={false}
              tick={{ fill: "var(--muted-foreground)" }}
              width={56}
            />
            {/* Marker area 80 px² ≈ 10 px across (≥ 8 px), with a surface ring for overlaps. */}
            <ZAxis range={[80, 80]} />
            <ReferenceLine x={7} stroke="var(--muted-foreground)" strokeDasharray="4 4" />
            <ReferenceLine y={0.1} stroke="var(--muted-foreground)" strokeDasharray="4 4" />
            <Tooltip
              content={<PointTooltip />}
              cursor={{ strokeDasharray: "3 3", stroke: "var(--border)" }}
              isAnimationActive={false}
            />
            <Scatter
              data={others}
              stroke="var(--card)"
              strokeWidth={1.5}
              shape="circle"
              onClick={open}
              className="cursor-pointer"
              isAnimationActive={false}
            >
              {others.map((p) => (
                <Cell key={p.id} fill={SEVERITY_FILL[severityFromCvss(p.cvss)]} />
              ))}
            </Scatter>
            {/* KEV drawn last (on top) as outlined diamonds, so they stand out whatever their colour. */}
            <Scatter
              data={kev}
              stroke="var(--foreground)"
              strokeWidth={1.5}
              shape="diamond"
              onClick={open}
              className="cursor-pointer"
              isAnimationActive={false}
            >
              {kev.map((p) => (
                <Cell key={p.id} fill={SEVERITY_FILL[severityFromCvss(p.cvss)]} />
              ))}
            </Scatter>
          </ScatterChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}

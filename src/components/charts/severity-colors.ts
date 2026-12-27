import type { ChartSeverity } from "@/lib/queries/dashboard";

/**
 * Severity charts reuse the hues of the severity badges (red / orange / amber / sky) so a chart
 * reads like the badges next to it. Steps were picked with the dataviz validator, on all pairs
 * (the risk matrix scatters them freely), on white and on the dark card surface:
 * - light: every pair ΔE ≥ 15 (normal vision) and ≥ 12 (colour-blind); amber and sky sit under
 *   3:1 on white, relieved by text labels everywhere and a table view under each chart;
 * - dark: every pair ΔE ≥ 15 / ≥ 11.7, all ≥ 3:1; amber is brighter than the usual mark band
 *   (L 0.80 vs 0.70): no darker amber keeps it distinct from orange, and an ochre stops reading
 *   as the badge's amber.
 * "Unknown" stays neutral grey. Values are CSS custom properties set by `SEVERITY_VARS_CLASS`.
 */
export const SEVERITY_VARS_CLASS =
  "[--sev-critical:#991b1b] [--sev-high:#ea580c] [--sev-medium:#f59e0b] [--sev-low:#0ea5e9] [--sev-unknown:#c2c2c2] " +
  "dark:[--sev-critical:#cc272e] dark:[--sev-high:#f06b0c] dark:[--sev-medium:#edb417] dark:[--sev-low:#2c9dd7] dark:[--sev-unknown:#474747]";

export const SEVERITY_FILL: Record<ChartSeverity, string> = {
  critical: "var(--sev-critical)",
  high: "var(--sev-high)",
  medium: "var(--sev-medium)",
  low: "var(--sev-low)",
  unknown: "var(--sev-unknown)",
};

/** Qualitative CVSS rating (FIRST scale) when only the score is known. */
export function severityFromCvss(score: number): ChartSeverity {
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  if (score > 0) return "low";
  return "unknown";
}

/** Stack order, from the baseline up (most severe anchored on the axis). Client-safe copy. */
export const STACK_ORDER: readonly ChartSeverity[] = ["critical", "high", "medium", "low", "unknown"];

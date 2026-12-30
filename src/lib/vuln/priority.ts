import type { PriorityLevel, PriorityReason } from "./types";

export interface PriorityInput {
  rejected: boolean;
  withdrawn: boolean;
  malware: boolean;
  cvssScore: number | null;
  epssScore: number | null;
  isKev: boolean;
  kevRansomware: boolean;
  ssvcExploitation: "none" | "poc" | "active" | null;
  ssvcAutomatable: "yes" | "no" | null;
  hasExploitRef: boolean;
}

export interface PriorityResult {
  priority: PriorityLevel;
  score: number;
  reasons: PriorityReason[];
}

/**
 * Patch priority, adapted from cve-sentinel:
 * - P0 rejected / withdrawn (hidden by default)
 * - P1 malware, KEV, SSVC exploitation=active, or EPSS ≥ 0.5 with CVSS ≥ 7
 * - P2 EPSS ≥ 0.1, or CVSS ≥ 9 with a public exploit / automatable
 * - P3 CVSS ≥ 7
 * - P4 everything else (including unscored)
 * `score` orders items inside a level; `reasons` explains the decision in the UI.
 */
export function assessPriority(input: PriorityInput): PriorityResult {
  const reasons: PriorityReason[] = [];
  const cvss = input.cvssScore ?? 0;
  const epss = input.epssScore ?? 0;
  const poc = input.ssvcExploitation === "poc" || input.hasExploitRef;
  const active = input.ssvcExploitation === "active";
  const automatable = input.ssvcAutomatable === "yes";

  if (input.malware) reasons.push("malware");
  if (input.isKev) reasons.push("kev");
  if (input.kevRansomware) reasons.push("ransomware");
  if (active) reasons.push("ssvc_active");
  if (epss >= 0.5) reasons.push("epss_very_high");
  else if (epss >= 0.1) reasons.push("epss_high");
  if (cvss >= 9) reasons.push("cvss_critical");
  else if (cvss >= 7) reasons.push("cvss_high");
  if (poc && !active) reasons.push("poc");
  if (automatable) reasons.push("automatable");
  if (input.cvssScore === null && !input.malware) reasons.push("unscored");

  const score =
    Math.round(
      (cvss * 4 +
        epss * 30 +
        (input.isKev || active ? 20 : poc ? 8 : 0) +
        (input.kevRansomware ? 5 : 0) +
        (automatable ? 5 : 0) +
        (input.malware ? 50 : 0)) *
        10,
    ) / 10;

  let priority: PriorityLevel;
  if (input.rejected || input.withdrawn) priority = 0;
  else if (input.malware || input.isKev || active || (epss >= 0.5 && cvss >= 7)) priority = 1;
  else if (epss >= 0.1 || (cvss >= 9 && (poc || automatable))) priority = 2;
  else if (cvss >= 7) priority = 3;
  else priority = 4;

  return { priority, score, reasons };
}

/** CVSS base score → qualitative severity (same thresholds for v3.x and v4.0). */
export function severityFromScore(score: number | null): "critical" | "high" | "medium" | "low" | "none" | "unknown" {
  if (score === null || Number.isNaN(score)) return "unknown";
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  if (score > 0) return "low";
  return "none";
}

/** Source qualitative severity (GHSA "moderate", NVD "MEDIUM"…) → normalized severity. */
export function normalizeSeverityLabel(
  label: string | undefined | null,
): "critical" | "high" | "medium" | "low" | "unknown" {
  switch (label?.toLowerCase()) {
    case "critical":
      return "critical";
    case "high":
    case "important":
      return "high";
    case "moderate":
    case "medium":
      return "medium";
    case "low":
      return "low";
    default:
      return "unknown";
  }
}

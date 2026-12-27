import type { ComponentKind, NotificationKind, NotificationThreshold, TriageStatus } from "@/lib/db/schema/app";
import type { SourceName } from "@/lib/vuln/types";

/**
 * Option lists and language-neutral labels shared by pages, components, queries and the CSV
 * export. Translated labels live in the `labels` namespace of the messages.
 * Pure data: importable from Server and Client Components.
 */

export const SEVERITIES = ["critical", "high", "medium", "low", "none", "unknown"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const PRIORITIES = [1, 2, 3, 4, 0] as const;
export type Priority = (typeof PRIORITIES)[number];

export const SOURCE_LABELS: Record<SourceName, string> = {
  nvd: "NVD",
  cve5: "CVE List V5",
  ghsa: "GitHub Advisories",
  osv: "OSV",
  kev: "CISA KEV",
  epss: "FIRST EPSS",
};

/** Label of a source name, tolerant to unknown values. */
export function sourceLabel(source: string): string {
  return (SOURCE_LABELS as Record<string, string>)[source] ?? source;
}

export const TRIAGE_STATUSES = [
  "open",
  "in_progress",
  "fixed",
  "accepted",
  "not_applicable",
] as const satisfies readonly TriageStatus[];

export const NOTIFICATION_KINDS = [
  "new_match",
  "kev_added",
  "malware",
  "priority_raised",
] as const satisfies readonly NotificationKind[];

export const NOTIFICATION_THRESHOLDS = ["all", "high", "priority"] as const satisfies readonly NotificationThreshold[];

/** Language-package ecosystems offered in the component form (OSV spelling). */
export const PACKAGE_ECOSYSTEMS = [
  "npm",
  "PyPI",
  "Maven",
  "Go",
  "crates.io",
  "Packagist",
  "NuGet",
  "RubyGems",
  "Hex",
  "Pub",
  "GitHub Actions",
] as const;

/** Suggested distro releases (OSV ecosystem naming); free input is still accepted. */
export const DISTRO_ECOSYSTEM_SUGGESTIONS = [
  "Debian:13",
  "Debian:12",
  "Debian:11",
  "Ubuntu:24.04:LTS",
  "Ubuntu:22.04:LTS",
  "Ubuntu:20.04:LTS",
  "Alpine:v3.22",
  "Alpine:v3.21",
  "Alpine:v3.20",
  "Rocky Linux:9",
  "AlmaLinux:9",
  "Red Hat:enterprise_linux:9",
  "SUSE:Linux Enterprise Server 15 SP6",
  "openSUSE:Leap 15.6",
  "Wolfi",
  "Chainguard",
] as const;

export const COMPONENT_KINDS = ["package", "os", "product"] as const satisfies readonly ComponentKind[];

/** Human-readable label of a component, whatever its kind. */
export function componentLabel(c: {
  kind: string;
  ecosystem: string | null;
  name: string | null;
  vendor: string | null;
  product: string | null;
}): string {
  if (c.kind === "product") return `${c.vendor ?? "?"}/${c.product ?? "?"}`;
  if (c.kind === "os") return c.ecosystem ?? "?";
  return `${c.ecosystem ?? "?"} · ${c.name ?? "?"}`;
}

/** Labels of the provider keys used by the connectors themselves. */
const BUILTIN_PROVIDER_LABELS: Record<string, string> = {
  nvd: "NVD",
  "nvd@nist.gov": "NVD",
  github: "GitHub",
  "security-advisories@github.com": "GitHub",
  osv: "OSV",
  "cisa-adp": "CISA ADP",
};

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Human label of a CVSS provider: connector keys, then names from the NVD source API
 * (`names`, keyed by lower-cased identifier), else "CNA" for a bare UUID, else the raw value.
 */
export function providerLabel(
  provider: string | null | undefined,
  names: Readonly<Record<string, string>> = {},
): string {
  const raw = provider?.trim() ?? "";
  if (!raw) return "—";
  const key = raw.toLowerCase();
  return BUILTIN_PROVIDER_LABELS[key] ?? names[key] ?? (UUID_RE.test(raw) ? "CNA" : raw);
}

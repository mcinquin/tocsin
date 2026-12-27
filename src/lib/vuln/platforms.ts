import type { PlatformCpe, PlatformRequirement } from "./types";

/** Distinct platforms kept per requirement: Cisco configurations list hundreds of hardware models. */
export const MAX_PLATFORMS_PER_REQUIREMENT = 10;

const platformKey = (p: PlatformCpe) => `${p.part ?? ""}:${p.vendor}:${p.product}`;

/**
 * Build a requirement from platform alternatives: deduplicated on (part, vendor, product), capped at
 * `MAX_PLATFORMS_PER_REQUIREMENT` (the rest is counted in `more`). Returns null when empty.
 */
export function buildPlatformRequirement(platforms: readonly PlatformCpe[], omitted = 0): PlatformRequirement | null {
  const distinct = [...new Map(platforms.map((p) => [platformKey(p), p])).values()];
  if (distinct.length === 0) return null;
  const kept = distinct.slice(0, MAX_PLATFORMS_PER_REQUIREMENT);
  const more = distinct.length - kept.length + omitted;
  return more > 0 ? { anyOf: kept, more } : { anyOf: kept };
}

/**
 * Union of single-requirement conditions ("on A" or "on B" ⇒ "on A or B").
 * `more` counters are added, which may overcount when the omitted platforms overlap (display only).
 */
export function mergePlatformRequirements(requirements: readonly PlatformRequirement[]): PlatformRequirement | null {
  return buildPlatformRequirement(
    requirements.flatMap((r) => r.anyOf),
    requirements.reduce((sum, r) => sum + (r.more ?? 0), 0),
  );
}

/** True when the row only applies on some platforms (NVD `AND` configuration). */
export function hasPlatformCondition(
  platforms: readonly PlatformRequirement[] | null | undefined,
): platforms is PlatformRequirement[] {
  return Array.isArray(platforms) && platforms.some((r) => r.anyOf.length > 0);
}

/**
 * Human-readable platform condition, e.g. `cisco catalyst_9300, cisco catalyst_9400 (+12)`.
 * Several requirements (rare: application AND OS AND hardware) are joined with ` + `.
 */
export function formatPlatformRequirements(platforms: readonly PlatformRequirement[] | null | undefined): string {
  if (!hasPlatformCondition(platforms)) return "";
  return platforms
    .filter((r) => r.anyOf.length > 0)
    .map((r) => `${r.anyOf.map((p) => `${p.vendor} ${p.product}`).join(", ")}${r.more ? ` (+${r.more})` : ""}`)
    .join(" + ");
}

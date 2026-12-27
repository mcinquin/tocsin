/** Identifier helpers: normalization and canonical-id ranking. */

const CVE_RE = /^CVE-\d{4}-\d{4,}$/i;
const GHSA_RE = /^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/i;

/** True for a syntactically valid CVE id. */
export function isCveId(id: string): boolean {
  return CVE_RE.test(id);
}

/** True for a syntactically valid GHSA id. */
export function isGhsaId(id: string): boolean {
  return GHSA_RE.test(id);
}

/**
 * Normalize an identifier: trims, uppercases CVE ids, and uses the GitHub casing for GHSA
 * (`GHSA-` prefix, lowercase body). Other ids (DEBIAN-CVE-…, MAL-…, PYSEC-…) are only trimmed.
 */
export function normalizeId(raw: string): string {
  const id = raw.trim();
  if (isCveId(id)) return id.toUpperCase();
  if (isGhsaId(id)) return `GHSA${id.slice(4).toLowerCase()}`;
  return id;
}

/** Lower rank = better canonical id. CVE > GHSA > anything else; ties broken alphabetically. */
export function idRank(id: string): number {
  if (isCveId(id)) return 0;
  if (isGhsaId(id)) return 1;
  if (id.startsWith("MAL-")) return 2;
  return 3;
}

/** Pick the canonical id among candidates (never empty input). */
export function pickCanonicalId(ids: readonly string[]): string {
  const sorted = [...new Set(ids)].sort((a, b) => idRank(a) - idRank(b) || a.localeCompare(b));
  const first = sorted[0];
  if (!first) throw new Error("pickCanonicalId: no candidate id");
  return first;
}

/** `sourceId` of the share of a multi-CVE advisory that covers one CVE (`DSA-5800-1#CVE-2024-9632`). */
export function advisoryShareId(advisoryId: string, cve: string): string {
  return `${advisoryId}#${cve}`;
}

import "server-only";
import { getDb } from "@/lib/db/client";
import {
  getTriageHistory,
  getUserMatchesForVulnerability,
  getVulnerabilityDetail,
  resolveVulnerabilityId,
} from "@/lib/queries/vulns";

/** Route parameter as typed in the URL (percent-encoded or not). */
export function decodeVulnParam(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

/** Canonical id of a requested identifier (aliases such as GHSA-… resolve to it), or null. */
export async function resolveVulnParam(raw: string): Promise<{ requested: string; canonical: string | null }> {
  const requested = decodeVulnParam(raw);
  return { requested, canonical: await resolveVulnerabilityId(getDb(), requested) };
}

/** Everything the detail views show: the vulnerability, the user's matches and their triage history. */
export async function loadVulnerabilityView(userId: string, id: string) {
  const db = getDb();
  const detail = await getVulnerabilityDetail(db, id);
  if (!detail) return null;
  const matches = await getUserMatchesForVulnerability(db, userId, id);
  const history = await getTriageHistory(db, id, [...new Set(matches.map((m) => m.projectId))]);
  return { ...detail, matches, history };
}

export type VulnerabilityView = NonNullable<Awaited<ReturnType<typeof loadVulnerabilityView>>>;

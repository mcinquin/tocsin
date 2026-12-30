import { z } from "zod";
import type { Env } from "@/lib/env";
import { fetchWithRetry } from "@/worker/lib/http";

/** GitHub repository publishing the CVE List V5 releases. */
export const CVELIST_REPO = "CVEProject/cvelistV5";

const releaseSchema = z.object({
  tag_name: z.string(),
  published_at: z.string().nullable(),
  assets: z.array(z.object({ name: z.string(), browser_download_url: z.string().url(), size: z.number() })),
});
const releasesSchema = z.array(releaseSchema);

/** A GitHub release of CVEProject/cvelistV5. */
export type CvelistRelease = z.infer<typeof releaseSchema>;

const BASELINE_RE = /^(\d{4}-\d{2}-\d{2})_all_CVEs_at_midnight\.zip(?:\.zip)?$/;
const DELTA_RE = /^(\d{4}-\d{2}-\d{2})_delta_CVEs_at_.+\.zip$/;

function githubHeaders(env: Pick<Env, "GITHUB_TOKEN">): Record<string, string> {
  return {
    accept: "application/vnd.github+json",
    "x-github-api-version": "2022-11-28",
    ...(env.GITHUB_TOKEN ? { authorization: `Bearer ${env.GITHUB_TOKEN}` } : {}),
  };
}

/** Fetch one page of releases (newest first). */
export async function fetchReleasePage(
  env: Pick<Env, "GITHUB_TOKEN">,
  page: number,
  perPage = 100,
): Promise<CvelistRelease[]> {
  const url = `https://api.github.com/repos/${CVELIST_REPO}/releases?per_page=${perPage}&page=${page}`;
  const response = await fetchWithRetry(url, { headers: githubHeaders(env), retryOn: [403] });
  return releasesSchema.parse(await response.json());
}

/**
 * Releases published strictly after `since`, newest first. `complete` is false when the listing
 * ran out (or hit `maxPages`) before reaching `since`, i.e. there may be a gap.
 */
export async function listReleasesSince(
  env: Pick<Env, "GITHUB_TOKEN">,
  since: Date,
  maxPages = 30,
): Promise<{ releases: CvelistRelease[]; complete: boolean }> {
  const releases: CvelistRelease[] = [];
  for (let page = 1; page <= maxPages; page++) {
    const batch = await fetchReleasePage(env, page);
    if (batch.length === 0) return { releases, complete: false };
    for (const release of batch) {
      if (!release.published_at) continue;
      if (new Date(release.published_at) <= since) return { releases, complete: true };
      releases.push(release);
    }
  }
  return { releases, complete: false };
}

/** The newest baseline asset ("all CVEs at midnight") among the given releases. */
export function findBaseline(
  releases: readonly CvelistRelease[],
): { url: string; date: string; name: string; size: number } | null {
  for (const release of releases) {
    for (const asset of release.assets) {
      const match = BASELINE_RE.exec(asset.name);
      if (match?.[1]) return { url: asset.browser_download_url, date: match[1], name: asset.name, size: asset.size };
    }
  }
  return null;
}

/** Delta archive to ingest for one UTC day. */
export interface DailyDelta {
  day: string;
  url: string;
  name: string;
  publishedAt: string;
}

/**
 * Hourly delta archives are cumulative since midnight UTC (and `<day>_delta_CVEs_at_end_of_day`
 * covers the whole day), so only the newest delta of each day is needed.
 * Returns one delta per day, oldest day first, restricted to releases published after `since`.
 */
export function pickDailyDeltas(releases: readonly CvelistRelease[], since: Date | null): DailyDelta[] {
  const byDay = new Map<string, DailyDelta>();
  for (const release of releases) {
    if (!release.published_at || (since && new Date(release.published_at) <= since)) continue;
    for (const asset of release.assets) {
      const day = DELTA_RE.exec(asset.name)?.[1];
      if (!day) continue;
      const current = byDay.get(day);
      if (!current || new Date(release.published_at) > new Date(current.publishedAt)) {
        byDay.set(day, { day, url: asset.browser_download_url, name: asset.name, publishedAt: release.published_at });
      }
    }
  }
  return [...byDay.values()].sort((a, b) => a.day.localeCompare(b.day));
}

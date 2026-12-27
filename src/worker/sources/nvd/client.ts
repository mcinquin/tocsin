import type { Env } from "@/lib/env";
import { logger } from "@/lib/logger";
import type { NormalizedRecord } from "@/lib/vuln/types";
import { fetchWithRetry, HttpError, RateGate } from "@/worker/lib/http";
import { nvdPageSchema, parseNvdCve } from "./parse";

export const NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0";
export const NVD_PAGE_SIZE = 2000;
/** NVD rejects date ranges over 120 days; stay one day below. */
export const NVD_MAX_WINDOW_DAYS = 119;

const DAY_MS = 86_400_000;

/** Process-wide gates: NVD allows 5 requests / 30 s without key, 50 / 30 s with one. */
const gates = new Map<number, RateGate>();
export function gateFor(env: Pick<Env, "NVD_API_KEY">): RateGate {
  const interval = env.NVD_API_KEY ? 700 : 6500;
  let gate = gates.get(interval);
  if (!gate) {
    gate = new RateGate(interval);
    gates.set(interval, gate);
  }
  return gate;
}

export interface DateWindow {
  start: Date;
  end: Date;
}

/** Split [start, end] into consecutive windows of at most `maxDays` days. */
export function splitDateWindows(start: Date, end: Date, maxDays = NVD_MAX_WINDOW_DAYS): DateWindow[] {
  const windows: DateWindow[] = [];
  const step = maxDays * DAY_MS;
  for (let from = start.getTime(); from < end.getTime(); from += step) {
    windows.push({ start: new Date(from), end: new Date(Math.min(from + step, end.getTime())) });
  }
  return windows;
}

/** NVD date parameter (ISO-8601 with milliseconds, UTC). */
export const nvdDateParam = (date: Date) => date.toISOString();

export interface NvdPage {
  records: NormalizedRecord[];
  /** Items that failed validation (logged and skipped). */
  invalid: number;
  totalResults: number;
  startIndex: number;
  resultsPerPage: number;
}

/** Fetch and parse one page of the NVD CVE API. */
export async function fetchNvdPage(env: Pick<Env, "NVD_API_KEY">, params: Record<string, string>): Promise<NvdPage> {
  const url = `${NVD_API_URL}?${new URLSearchParams(params).toString()}`;
  const response = await fetchWithRetry(url, {
    headers: env.NVD_API_KEY ? { apiKey: env.NVD_API_KEY } : {},
    // NVD answers 403 when the rate limit is exceeded.
    retryOn: [403],
    attempts: 5,
    baseDelayMs: 6000,
    timeoutMs: 180_000,
    beforeAttempt: gateFor(env).wait,
  });
  const page = nvdPageSchema.parse(await response.json());
  const records: NormalizedRecord[] = [];
  let invalid = 0;
  for (const item of page.vulnerabilities) {
    try {
      records.push(parseNvdCve(item.cve));
    } catch (error) {
      invalid++;
      logger.warn({ err: String(error).slice(0, 500) }, "Skipping invalid NVD item");
    }
  }
  return {
    records,
    invalid,
    totalResults: page.totalResults,
    startIndex: page.startIndex,
    resultsPerPage: page.resultsPerPage,
  };
}

/**
 * Walk every page of an NVD query (`startIndex` pagination) and hand each page to `onPage`.
 * Returns the number of records seen.
 */
export async function forEachNvdPage(
  env: Pick<Env, "NVD_API_KEY">,
  params: Record<string, string>,
  onPage: (page: NvdPage) => Promise<void>,
): Promise<number> {
  let startIndex = 0;
  let seen = 0;
  for (;;) {
    const page = await fetchNvdPage(env, {
      ...params,
      resultsPerPage: String(NVD_PAGE_SIZE),
      startIndex: String(startIndex),
    });
    await onPage(page);
    const count = page.records.length + page.invalid;
    seen += count;
    startIndex += count;
    if (count === 0 || startIndex >= page.totalResults) return seen;
  }
}

/**
 * Fetch specific CVEs by id (one request each, rate limited).
 * Ids unknown to NVD are returned in `missing`; other errors propagate.
 */
export async function fetchNvdCves(
  env: Pick<Env, "NVD_API_KEY">,
  ids: readonly string[],
): Promise<{ records: NormalizedRecord[]; missing: string[] }> {
  const records: NormalizedRecord[] = [];
  const missing: string[] = [];
  for (const id of ids) {
    try {
      const page = await fetchNvdPage(env, { cveId: id });
      const found = page.records.filter((r) => r.sourceId.toUpperCase() === id.toUpperCase());
      if (found.length === 0) missing.push(id);
      records.push(...found);
    } catch (error) {
      if (error instanceof HttpError && error.status === 404) {
        missing.push(id);
        continue;
      }
      throw error;
    }
  }
  return { records, missing };
}

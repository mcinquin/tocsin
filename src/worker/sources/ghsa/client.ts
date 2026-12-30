import { z } from "zod";
import { fetchWithRetry, HttpError } from "@/worker/lib/http";
import { ghsaAdvisorySchema, type GhsaAdvisory, type GhsaType } from "./schema";

export const GHSA_API_URL = "https://api.github.com/advisories";
const MAX_PER_PAGE = 100;

/** Raised when the GitHub rate limit is exhausted and waiting would exceed the allowed delay. */
export class GhsaRateLimitError extends Error {
  constructor(readonly resetAt: Date) {
    super(`GitHub API rate limit exhausted until ${resetAt.toISOString()}`);
    this.name = "GhsaRateLimitError";
  }
}

/** Query of `GET /advisories`. The same query must be reused to resume from an `after` cursor. */
export interface AdvisoryQuery {
  type: GhsaType;
  /** Only advisories published or updated after this instant (`modified=>…`). */
  modifiedSince?: Date;
  /** Only advisories published in this period, bounds included (`published=start..end`). */
  publishedBetween?: { start: Date; end: Date };
  ecosystem?: string;
  sort?: "published" | "updated";
  direction?: "asc" | "desc";
  /** 1–100, default 100. */
  perPage?: number;
}

export interface AdvisoryPage {
  /** Advisories that passed validation. */
  advisories: GhsaAdvisory[];
  /** Number of entries dropped because they failed validation. */
  invalid: number;
  /** `after` cursor of the next page, null on the last page. */
  nextCursor: string | null;
  /** 1-based page index within this pagination call. */
  index: number;
}

export interface PaginateOptions {
  token?: string;
  /** Resume after this cursor (the `after` value of a previous `nextCursor`). */
  after?: string | null;
  /** Stop after this many pages (the result then has `done: false`). */
  maxPages?: number;
  /** Longest wait accepted when the rate limit is exhausted; beyond it GhsaRateLimitError is thrown. Default 2 min. */
  maxRateLimitWaitMs?: number;
  /** Test hook. */
  sleep?: (ms: number) => Promise<void>;
  /** Test hook: retry attempts passed to fetchWithRetry. */
  attempts?: number;
}

export interface PaginateResult {
  pages: number;
  /** Cursor to resume from; null when the listing is exhausted. */
  nextCursor: string | null;
  done: boolean;
}

const defaultSleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/** Format a date as accepted by the `modified` and `published` filters (`YYYY-MM-DDTHH:MM:SSZ`, no milliseconds). */
export function formatGithubDate(date: Date): string {
  return date.toISOString().replace(/\.\d{3}Z$/, "Z");
}

/** Build the request URL for a query and an optional cursor. */
export function buildAdvisoriesUrl(query: AdvisoryQuery, after?: string | null): string {
  const url = new URL(GHSA_API_URL);
  url.searchParams.set("type", query.type);
  url.searchParams.set("per_page", String(Math.min(Math.max(query.perPage ?? MAX_PER_PAGE, 1), MAX_PER_PAGE)));
  if (query.ecosystem) url.searchParams.set("ecosystem", query.ecosystem);
  if (query.modifiedSince) url.searchParams.set("modified", `>${formatGithubDate(query.modifiedSince)}`);
  if (query.publishedBetween)
    url.searchParams.set(
      "published",
      `${formatGithubDate(query.publishedBetween.start)}..${formatGithubDate(query.publishedBetween.end)}`,
    );
  if (query.sort) url.searchParams.set("sort", query.sort);
  if (query.direction) url.searchParams.set("direction", query.direction);
  if (after) url.searchParams.set("after", after);
  return url.toString();
}

/**
 * Extract the `after` cursor of the `rel="next"` link from a `Link` header.
 * Returns null when there is no next page; throws when the next link has no `after` parameter
 * (GitHub switched to another pagination scheme: resuming would be unsafe).
 */
export function parseNextCursor(link: string | null): string | null {
  if (!link) return null;
  for (const part of link.split(",")) {
    const match = /<([^>]+)>\s*;\s*rel="?([^";]+)"?/.exec(part.trim());
    if (!match?.[1] || !match[2]?.split(/\s+/).includes("next")) continue;
    const after = new URL(match[1]).searchParams.get("after");
    if (!after) throw new Error(`GHSA next link without an "after" cursor: ${match[1]}`);
    return after;
  }
  return null;
}

interface RateState {
  remaining: number | null;
  resetAt: Date | null;
}

function readRateHeaders(headers: Headers): RateState {
  const remaining = headers.get("x-ratelimit-remaining");
  const reset = headers.get("x-ratelimit-reset");
  return {
    remaining: remaining !== null && remaining !== "" && Number.isFinite(Number(remaining)) ? Number(remaining) : null,
    resetAt: reset !== null && reset !== "" && Number.isFinite(Number(reset)) ? new Date(Number(reset) * 1000) : null,
  };
}

const pageSchema = z.array(z.unknown());

/**
 * Walk `GET /advisories` page by page following the `Link` header (cursor pagination, no total)
 * and call `onPage` for each page, in order. The next request starts only after `onPage` resolved,
 * so a caller can persist `page.nextCursor` once the page is stored.
 *
 * Rate limit: reads `x-ratelimit-remaining`/`x-ratelimit-reset`; when exhausted, sleeps until the
 * reset if it is within `maxRateLimitWaitMs`, otherwise throws GhsaRateLimitError (also thrown on a
 * 403/429 "rate limit" response). Advisories failing validation are skipped and counted.
 */
export async function paginateAdvisories(
  query: AdvisoryQuery,
  onPage: (page: AdvisoryPage) => Promise<void>,
  options: PaginateOptions = {},
): Promise<PaginateResult> {
  const {
    token,
    maxPages = Number.POSITIVE_INFINITY,
    maxRateLimitWaitMs = 120_000,
    sleep = defaultSleep,
    attempts,
  } = options;
  const headers: Record<string, string> = {
    accept: "application/vnd.github+json",
    "x-github-api-version": "2022-11-28",
    ...(token ? { authorization: `Bearer ${token}` } : {}),
  };

  let cursor = options.after ?? null;
  let pages = 0;
  let rate: RateState = { remaining: null, resetAt: null };

  while (pages < maxPages) {
    if (rate.remaining === 0) {
      const resetAt = rate.resetAt ?? new Date(Date.now() + 60_000);
      const waitMs = resetAt.getTime() - Date.now() + 1000;
      if (waitMs > maxRateLimitWaitMs) throw new GhsaRateLimitError(resetAt);
      if (waitMs > 0) await sleep(waitMs);
    }

    let response: Response;
    try {
      response = await fetchWithRetry(buildAdvisoriesUrl(query, cursor), {
        headers,
        ...(attempts ? { attempts } : {}),
      });
    } catch (error) {
      if (
        error instanceof HttpError &&
        (error.status === 403 || error.status === 429) &&
        /rate limit/i.test(error.message)
      ) {
        throw new GhsaRateLimitError(new Date(Date.now() + 60_000));
      }
      throw error;
    }
    rate = readRateHeaders(response.headers);

    const body = pageSchema.parse(await response.json());
    const advisories: GhsaAdvisory[] = [];
    let invalid = 0;
    for (const item of body) {
      const parsed = ghsaAdvisorySchema.safeParse(item);
      if (parsed.success) advisories.push(parsed.data);
      else invalid++;
    }

    const nextCursor = parseNextCursor(response.headers.get("link"));
    pages++;
    await onPage({ advisories, invalid, nextCursor, index: pages });
    cursor = nextCursor;
    if (!nextCursor) return { pages, nextCursor: null, done: true };
  }
  return { pages, nextCursor: cursor, done: false };
}

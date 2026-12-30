import { afterEach, describe, expect, it, vi } from "vitest";
import {
  buildAdvisoriesUrl,
  GhsaRateLimitError,
  paginateAdvisories,
  parseNextCursor,
  type AdvisoryPage,
} from "./client";

const advisory = (id: string) => ({ ghsa_id: id, type: "reviewed", vulnerabilities: [] });

function jsonResponse(body: unknown, headers: Record<string, string> = {}, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
}

const nextLink = (after: string) =>
  `<https://api.github.com/advisories?type=reviewed&per_page=100&after=${encodeURIComponent(after)}>; rel="next"`;

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("parseNextCursor", () => {
  it("extracts the after cursor of rel=next", () => {
    const link =
      '<https://api.github.com/advisories?type=reviewed&per_page=2&after=Y3Vyc29yOnYyOpK0MjAyNi0xMi0yMFQwMjoxMTowM1rOAAhwvw%3D%3D>; rel="next", ' +
      '<https://api.github.com/advisories?type=reviewed&per_page=2&before=abc>; rel="prev"';
    expect(parseNextCursor(link)).toBe("Y3Vyc29yOnYyOpK0MjAyNi0xMi0yMFQwMjoxMTowM1rOAAhwvw==");
  });

  it("returns null without a next link", () => {
    expect(parseNextCursor(null)).toBeNull();
    expect(parseNextCursor('<https://api.github.com/advisories?before=abc>; rel="prev"')).toBeNull();
  });

  it("refuses a next link without cursor", () => {
    expect(() => parseNextCursor('<https://api.github.com/advisories?page=2>; rel="next"')).toThrow(/after/);
  });
});

describe("buildAdvisoriesUrl", () => {
  it("encodes a publication period", () => {
    const url = new URL(
      buildAdvisoriesUrl({
        type: "reviewed",
        publishedBetween: { start: new Date("2026-12-20T12:00:00.500Z"), end: new Date("2026-12-27T12:00:00Z") },
      }),
    );
    expect(url.searchParams.get("published")).toBe("2026-12-20T12:00:00Z..2026-12-27T12:00:00Z");
  });

  it("encodes filters and the cursor", () => {
    const url = new URL(
      buildAdvisoriesUrl(
        {
          type: "malware",
          modifiedSince: new Date("2026-12-25T10:00:00.123Z"),
          sort: "updated",
          direction: "asc",
          perPage: 500,
        },
        "abc=",
      ),
    );
    expect(Object.fromEntries(url.searchParams)).toEqual({
      type: "malware",
      per_page: "100",
      modified: ">2026-12-25T10:00:00Z",
      sort: "updated",
      direction: "asc",
      after: "abc=",
    });
  });
});

describe("paginateAdvisories", () => {
  it("follows Link headers until the last page, in order", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse([advisory("GHSA-2222-2222-2222"), { bogus: true }], { link: nextLink("c1") }))
      .mockResolvedValueOnce(jsonResponse([advisory("GHSA-3333-3333-3333")], { link: nextLink("c2") }))
      .mockResolvedValueOnce(jsonResponse([advisory("GHSA-4444-4444-4444")]));
    vi.stubGlobal("fetch", fetchMock);

    const pages: AdvisoryPage[] = [];
    const result = await paginateAdvisories({ type: "reviewed" }, async (page) => void pages.push(page), {
      token: "t0k",
    });

    expect(result).toEqual({ pages: 3, nextCursor: null, done: true });
    expect(pages.map((p) => [p.advisories.map((a) => a.ghsa_id), p.nextCursor, p.invalid])).toEqual([
      [["GHSA-2222-2222-2222"], "c1", 1],
      [["GHSA-3333-3333-3333"], "c2", 0],
      [["GHSA-4444-4444-4444"], null, 0],
    ]);
    const urls = fetchMock.mock.calls.map(([url]) => new URL(url as string));
    expect(urls[0]?.searchParams.has("after")).toBe(false);
    expect(urls[1]?.searchParams.get("after")).toBe("c1");
    expect(urls[2]?.searchParams.get("after")).toBe("c2");
    const init = fetchMock.mock.calls[0]?.[1] as RequestInit;
    expect((init.headers as Record<string, string>).authorization).toBe("Bearer t0k");
  });

  it("resumes from a cursor and stops after maxPages", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse([advisory("GHSA-2222-2222-2222")], { link: nextLink("c6") }))
      .mockResolvedValueOnce(jsonResponse([advisory("GHSA-3333-3333-3333")], { link: nextLink("c7") }));
    vi.stubGlobal("fetch", fetchMock);

    const result = await paginateAdvisories({ type: "reviewed" }, async () => {}, { after: "c5", maxPages: 2 });
    expect(result).toEqual({ pages: 2, nextCursor: "c7", done: false });
    expect(new URL(fetchMock.mock.calls[0]?.[0] as string).searchParams.get("after")).toBe("c5");
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("waits for a short rate-limit reset", async () => {
    const reset = String(Math.floor(Date.now() / 1000) + 10);
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse([advisory("GHSA-2222-2222-2222")], {
          link: nextLink("c1"),
          "x-ratelimit-remaining": "0",
          "x-ratelimit-reset": reset,
        }),
      )
      .mockResolvedValueOnce(jsonResponse([]));
    vi.stubGlobal("fetch", fetchMock);
    const sleep = vi.fn(async () => {});

    const result = await paginateAdvisories({ type: "reviewed" }, async () => {}, {
      sleep,
      maxRateLimitWaitMs: 60_000,
    });
    expect(result.done).toBe(true);
    expect(sleep).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("throws GhsaRateLimitError when the reset is too far away", async () => {
    const reset = Math.floor(Date.now() / 1000) + 3600;
    const fetchMock = vi.fn().mockResolvedValueOnce(
      jsonResponse([advisory("GHSA-2222-2222-2222")], {
        link: nextLink("c1"),
        "x-ratelimit-remaining": "0",
        "x-ratelimit-reset": String(reset),
      }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const onPage = vi.fn(async () => {});
    const error = await paginateAdvisories({ type: "reviewed" }, onPage, { maxRateLimitWaitMs: 1000 }).catch(
      (e: unknown) => e,
    );
    expect(error).toBeInstanceOf(GhsaRateLimitError);
    expect((error as GhsaRateLimitError).resetAt.getTime()).toBe(reset * 1000);
    expect(onPage).toHaveBeenCalledTimes(1);
  });

  it("maps a 403 rate-limit response to GhsaRateLimitError", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(jsonResponse({ message: "API rate limit exceeded for 1.2.3.4." }, {}, 403)),
    );
    await expect(paginateAdvisories({ type: "reviewed" }, async () => {})).rejects.toBeInstanceOf(GhsaRateLimitError);
  });
});

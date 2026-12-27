import type { OsvRange } from "@/lib/vuln/types";

/** Words of the interface language used in version ranges. */
interface RangeWords {
  /** Joins two bounds: "and" / "et". */
  and: string;
  /** No bound at all: "all versions". */
  allVersions: string;
}

/** OSV range events as readable text, one line per interval ("≥ 1.0 and < 1.4.2"). */
export function formatOsvRanges(ranges: OsvRange[], words: RangeWords): string[] {
  const lines: string[] = [];
  const lower = (start: string | null) => (start === null || start === "0" ? null : `≥ ${start}`);
  const close = (start: string | null, upper: string) =>
    lines.push([lower(start), upper].filter(Boolean).join(` ${words.and} `));
  for (const range of ranges) {
    if (range.type === "GIT") continue;
    let start: string | null = null;
    let isOpen = false;
    for (const event of range.events) {
      if (event.introduced !== undefined) {
        if (isOpen) lines.push(lower(start) ?? words.allVersions);
        start = event.introduced;
        isOpen = true;
      }
      if (event.fixed !== undefined) {
        close(start, `< ${event.fixed}`);
        isOpen = false;
      }
      if (event.last_affected !== undefined) {
        close(start, `≤ ${event.last_affected}`);
        isOpen = false;
      }
    }
    if (isOpen) lines.push(lower(start) ?? words.allVersions);
  }
  return lines;
}

/** Fixed versions announced in OSV ranges. */
export function fixedVersionsOf(ranges: OsvRange[]): string[] {
  return [
    ...new Set(ranges.flatMap((r) => (r.type === "GIT" ? [] : r.events.flatMap((e) => (e.fixed ? [e.fixed] : []))))),
  ];
}

/** CPE-style product bounds as text. */
export function formatProductBounds(
  p: {
    versionExact: string | null;
    versionStartIncluding: string | null;
    versionStartExcluding: string | null;
    versionEndIncluding: string | null;
    versionEndExcluding: string | null;
  },
  words: RangeWords,
): string {
  if (p.versionExact && p.versionExact !== "*" && p.versionExact !== "-") return `= ${p.versionExact}`;
  const parts = [
    p.versionStartIncluding && `≥ ${p.versionStartIncluding}`,
    p.versionStartExcluding && `> ${p.versionStartExcluding}`,
    p.versionEndIncluding && `≤ ${p.versionEndIncluding}`,
    p.versionEndExcluding && `< ${p.versionEndExcluding}`,
  ].filter(Boolean);
  return parts.length ? parts.join(` ${words.and} `) : words.allVersions;
}

/** True for http(s) URLs (anything else is rendered as plain text, never as a link). */
export function isSafeHttpUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return url.protocol === "https:" || url.protocol === "http:";
  } catch {
    return false;
  }
}

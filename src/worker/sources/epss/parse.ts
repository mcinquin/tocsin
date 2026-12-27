import { z } from "zod";

export const EPSS_BASE_URL = "https://epss.empiricalsecurity.com";

/** URL of the daily EPSS file for a UTC date ("YYYY-MM-DD"). */
export const epssUrl = (date: string) => `${EPSS_BASE_URL}/epss_scores-${date}.csv.gz`;

const headerSchema = z.object({
  model_version: z.string().min(1),
  score_date: z.string().regex(/^\d{4}-\d{2}-\d{2}/),
});

export interface EpssMeta {
  modelVersion: string;
  /** "YYYY-MM-DD" */
  scoreDate: string;
}

export interface EpssRow {
  cve: string;
  score: number;
  percentile: number;
}

/** Parse the leading comment line: `#model_version:v2025.03.14,score_date:2025-06-01T12:55:00Z`. */
export function parseEpssHeader(line: string): EpssMeta {
  const fields = Object.fromEntries(
    line
      .replace(/^#/, "")
      .split(",")
      .map((pair) => {
        const index = pair.indexOf(":");
        return index < 0 ? [pair.trim(), ""] : [pair.slice(0, index).trim(), pair.slice(index + 1).trim()];
      }),
  );
  const parsed = headerSchema.parse(fields);
  return { modelVersion: parsed.model_version, scoreDate: parsed.score_date.slice(0, 10) };
}

const CVE_RE = /^CVE-\d{4}-\d{4,}$/;

/**
 * Parse a decompressed EPSS CSV. The metadata comes from the first line; rows are produced lazily
 * by scanning the text (≈300k lines), validated by hand rather than with Zod for speed.
 * Malformed lines are skipped and counted in `invalid` once iteration is complete.
 */
export function parseEpssCsv(text: string): { meta: EpssMeta; rows: Iterable<EpssRow>; stats: { invalid: number } } {
  const firstBreak = text.indexOf("\n");
  const firstLine = (firstBreak < 0 ? text : text.slice(0, firstBreak)).trim();
  if (!firstLine.startsWith("#")) throw new Error("EPSS file has no metadata line");
  const meta = parseEpssHeader(firstLine);
  const stats = { invalid: 0 };

  function* rows(): Generator<EpssRow> {
    let start = firstBreak < 0 ? text.length : firstBreak + 1;
    while (start < text.length) {
      let end = text.indexOf("\n", start);
      if (end < 0) end = text.length;
      const line = text.slice(start, end).trim();
      start = end + 1;
      if (line === "" || line.startsWith("#") || line.startsWith("cve,")) continue;
      const [cve, rawScore, rawPercentile] = line.split(",");
      const score = Number(rawScore);
      const percentile = Number(rawPercentile);
      if (!cve || !CVE_RE.test(cve) || !isProbability(rawScore, score) || !isProbability(rawPercentile, percentile)) {
        stats.invalid++;
        continue;
      }
      yield { cve, score, percentile };
    }
  }

  return { meta, rows: { [Symbol.iterator]: rows }, stats };
}

function isProbability(raw: string | undefined, value: number): boolean {
  return raw !== undefined && raw !== "" && Number.isFinite(value) && value >= 0 && value <= 1;
}

/** Priority bucket of an EPSS score, aligned with assessPriority thresholds (0.1 and 0.5). */
export function epssBucket(score: number | null | undefined): 0 | 1 | 2 {
  if (score == null) return 0;
  if (score >= 0.5) return 2;
  if (score >= 0.1) return 1;
  return 0;
}

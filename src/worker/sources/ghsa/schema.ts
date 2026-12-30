import { z } from "zod";

/** Advisory types exposed by `GET /advisories`. */
export const GHSA_TYPES = ["reviewed", "unreviewed", "malware"] as const;
export type GhsaType = (typeof GHSA_TYPES)[number];

const nullableString = z.string().nullish();

const cvssSchema = z
  .object({
    vector_string: nullableString,
    score: z.number().nullish(),
  })
  .nullish();

/**
 * One entry of `GET https://api.github.com/advisories` (REST, API version 2022-11-28).
 * Lenient on purpose: only `ghsa_id` and `type` are required, everything else may be null/missing.
 * Unknown fields (credits, epss, url…) are stripped.
 */
export const ghsaAdvisorySchema = z.object({
  ghsa_id: z.string().min(1),
  cve_id: nullableString,
  type: z.enum(GHSA_TYPES),
  summary: nullableString,
  description: nullableString,
  /** low | medium | high | critical | unknown (REST uses "medium", GraphQL "moderate"). */
  severity: nullableString,
  identifiers: z
    .array(z.object({ type: z.string(), value: z.string() }))
    .nullish()
    .transform((v) => v ?? []),
  references: z
    .array(z.string())
    .nullish()
    .transform((v) => v ?? []),
  source_code_location: nullableString,
  published_at: nullableString,
  updated_at: nullableString,
  github_reviewed_at: nullableString,
  nvd_published_at: nullableString,
  withdrawn_at: nullableString,
  vulnerabilities: z
    .array(
      z.object({
        package: z.object({ ecosystem: z.string(), name: z.string() }).nullish(),
        vulnerable_version_range: nullableString,
        // REST returns a string; older payloads used `{ identifier }`.
        first_patched_version: z
          .union([z.string(), z.object({ identifier: z.string() })])
          .nullish()
          .transform((v) => (v && typeof v === "object" ? v.identifier : v)),
        vulnerable_functions: z.array(z.string()).nullish(),
      }),
    )
    .nullish()
    .transform((v) => v ?? []),
  cvss_severities: z.object({ cvss_v3: cvssSchema, cvss_v4: cvssSchema }).nullish(),
  /** Legacy single CVSS field, only used when `cvss_severities` is absent. */
  cvss: cvssSchema,
  cwes: z
    .array(z.object({ cwe_id: z.string(), name: nullableString }))
    .nullish()
    .transform((v) => v ?? []),
});

export type GhsaAdvisory = z.infer<typeof ghsaAdvisorySchema>;

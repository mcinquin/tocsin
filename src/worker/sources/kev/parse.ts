import { z } from "zod";
import { isCveId, normalizeId } from "@/lib/vuln/ids";

export const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

const isoDate = z.string().regex(/^\d{4}-\d{2}-\d{2}$/);
const optionalText = z
  .string()
  .nullish()
  .transform((value) => (value?.trim() ? value.trim() : null));

const kevVulnerabilitySchema = z.object({
  cveID: z.string().refine(isCveId, "invalid CVE id"),
  vendorProject: optionalText,
  product: optionalText,
  vulnerabilityName: optionalText,
  dateAdded: isoDate,
  shortDescription: optionalText,
  requiredAction: optionalText,
  dueDate: isoDate.nullish().or(z.literal("")),
  knownRansomwareCampaignUse: z.string().optional(),
  notes: optionalText,
  cwes: z.array(z.string()).nullish(),
});

/** CISA KEV catalogue feed (unknown fields such as `forensicTriage` are ignored). */
export const kevCatalogSchema = z.object({
  catalogVersion: z.string(),
  dateReleased: z.string().optional(),
  count: z.number().int().optional(),
  vulnerabilities: z.array(kevVulnerabilitySchema),
});

/** One row of `kev_entries`. */
export interface KevEntry {
  cveId: string;
  vendor: string | null;
  product: string | null;
  name: string | null;
  description: string | null;
  requiredAction: string | null;
  notes: string | null;
  dateAdded: string;
  dueDate: string | null;
  ransomware: boolean;
  cwes: string[];
}

/**
 * Validate the KEV catalogue and map it to `kev_entries` rows (deduplicated by CVE).
 * Throws on an invalid or empty catalogue: an empty feed must never wipe the table.
 */
export function parseKevCatalog(json: unknown): { catalogVersion: string; entries: KevEntry[] } {
  const catalog = kevCatalogSchema.parse(json);
  if (catalog.vulnerabilities.length === 0) throw new Error("KEV catalogue is empty");
  const entries = new Map<string, KevEntry>();
  for (const v of catalog.vulnerabilities) {
    const cveId = normalizeId(v.cveID);
    entries.set(cveId, {
      cveId,
      vendor: v.vendorProject,
      product: v.product,
      name: v.vulnerabilityName,
      description: v.shortDescription,
      requiredAction: v.requiredAction,
      notes: v.notes,
      dateAdded: v.dateAdded,
      dueDate: v.dueDate || null,
      ransomware: v.knownRansomwareCampaignUse?.trim().toLowerCase() === "known",
      cwes: [...new Set((v.cwes ?? []).map((c) => c.trim()).filter((c) => /^CWE-\d+$/.test(c)))],
    });
  }
  return { catalogVersion: catalog.catalogVersion, entries: [...entries.values()] };
}

/** True when two entries differ in any stored field. */
export function kevEntryChanged(a: KevEntry, b: KevEntry): boolean {
  return (
    a.vendor !== b.vendor ||
    a.product !== b.product ||
    a.name !== b.name ||
    a.description !== b.description ||
    a.requiredAction !== b.requiredAction ||
    a.notes !== b.notes ||
    a.dateAdded !== b.dateAdded ||
    a.dueDate !== b.dueDate ||
    a.ransomware !== b.ransomware ||
    a.cwes.join(",") !== b.cwes.join(",")
  );
}

/** Placeholder vendor values found in CNA / CPE data, never shown as a vendor. */
const PLACEHOLDER_VENDORS = new Set(["", "*", "-", "n/a", "na", "unknown", "unspecified"]);
/** At most this many vendors are stored per vulnerability (keeps the GIN index small). */
export const MAX_VENDORS_PER_VULN = 20;

/**
 * Trailing legal form, only after a space or a comma ("oracle corporation", "qualcomm, inc.",
 * "huawei technologies co., ltd."), so "cisco", "hashicorp" or "zohocorp" are left alone.
 * Keep in step with the backfill of `drizzle/0003_dashboard_vendors.sql`.
 */
const LEGAL_SUFFIX =
  /[\s,]+(inc|incorporated|corp|corporation|co|company|ltd|limited|llc|gmbh|ag|sa|s\.a|plc|bv|b\.v|srl|s\.r\.l)\.?$/;

/**
 * Normalized vendor name for grouping and filtering: lowercase, `_` as space (CPE style vs CNA
 * style), single spaces, legal form removed. Not used for matching (CPE vendors are kept as-is).
 */
export function normalizeVendor(vendor: string): string {
  let v = vendor.toLowerCase().replaceAll("_", " ").replace(/\s+/g, " ").trim();
  for (let i = 0; i < 3; i++) {
    const next = v.replace(LEGAL_SUFFIX, "").trim();
    if (next === v) break;
    v = next;
  }
  return v;
}

/** Sorted, de-duplicated, normalized vendor list of a vulnerability, without placeholders. */
export function vendorList(vendors: readonly string[]): string[] {
  return [...new Set(vendors.map(normalizeVendor).filter((v) => !PLACEHOLDER_VENDORS.has(v)))]
    .sort()
    .slice(0, MAX_VENDORS_PER_VULN);
}

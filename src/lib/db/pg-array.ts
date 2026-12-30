/**
 * Postgres array literal for a `text[]` (or `uuid[]`) parameter: drizzle would otherwise expand a
 * JS array into a parameter list. Use as `= any(${toPgTextArray(ids)}::text[])`.
 */
export function toPgTextArray(values: readonly string[]): string {
  return `{${values.map((v) => `"${v.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`).join(",")}}`;
}

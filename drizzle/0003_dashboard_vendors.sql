ALTER TABLE "vulnerabilities" ADD COLUMN "vendors" text[] DEFAULT '{}'::text[] NOT NULL;--> statement-breakpoint
-- One-time backfill (merge keeps it up to date afterwards). Same rules as vendorList() /
-- normalizeVendor() in src/lib/vuln/vendors.ts: lowercase, "_" as space, legal form removed
-- (up to 3 times, after a space or comma), placeholders dropped, sorted, at most 20 per row.
-- Done before creating the GIN index so the index is built once.
UPDATE "vulnerabilities" v SET "vendors" = s.vendors
FROM (
  -- Normalize each distinct raw name once (a few thousand), not every affected_products row (millions).
  WITH names AS MATERIALIZED (
    SELECT name, btrim(regexp_replace(btrim(regexp_replace(btrim(regexp_replace(btrim(regexp_replace(lower(replace(name, '_', ' ')), '\s+', ' ', 'g')), '[[:space:],]+(inc|incorporated|corp|corporation|co|company|ltd|limited|llc|gmbh|ag|sa|s\.a|plc|bv|b\.v|srl|s\.r\.l)\.?$', '')), '[[:space:],]+(inc|incorporated|corp|corporation|co|company|ltd|limited|llc|gmbh|ag|sa|s\.a|plc|bv|b\.v|srl|s\.r\.l)\.?$', '')), '[[:space:],]+(inc|incorporated|corp|corporation|co|company|ltd|limited|llc|gmbh|ag|sa|s\.a|plc|bv|b\.v|srl|s\.r\.l)\.?$', '')) AS vendor
    FROM (SELECT DISTINCT vendor AS name FROM "affected_products") raw
  ), kept AS MATERIALIZED (
    SELECT name, vendor FROM names WHERE vendor NOT IN ('', '*', '-', 'n/a', 'na', 'unknown', 'unspecified')
  )
  SELECT d.vuln_id, (array_agg(d.vendor ORDER BY d.vendor))[1:20] AS vendors
  FROM (
    SELECT DISTINCT ap.vuln_id, n.vendor
    FROM "affected_products" ap
    JOIN kept n ON n.name = ap.vendor
  ) d
  GROUP BY d.vuln_id
) s
WHERE v.id = s.vuln_id;--> statement-breakpoint
CREATE INDEX "vulns_vendors_idx" ON "vulnerabilities" USING gin ("vendors");--> statement-breakpoint
CREATE INDEX "vulns_cwes_idx" ON "vulnerabilities" USING gin ("cwes");

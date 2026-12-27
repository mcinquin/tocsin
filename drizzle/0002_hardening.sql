DROP INDEX "vulns_modified_idx";--> statement-breakpoint
DROP INDEX "vulns_priority_idx";--> statement-breakpoint
DROP INDEX "vulns_severity_published_idx";--> statement-breakpoint
DROP INDEX "vulns_epss_idx";--> statement-breakpoint
ALTER TABLE "affected_products" ADD COLUMN "platforms" jsonb;--> statement-breakpoint
CREATE INDEX "vulns_published_desc_idx" ON "vulnerabilities" USING btree ("published_at" DESC NULLS LAST,"id");--> statement-breakpoint
CREATE INDEX "vulns_cvss_idx" ON "vulnerabilities" USING btree ("cvss_score" DESC NULLS LAST,"id");--> statement-breakpoint
CREATE INDEX "vulns_epss_rising_idx" ON "vulnerabilities" USING btree ("epss_delta_7d" DESC NULLS LAST) WHERE "vulnerabilities"."epss_delta_7d" >= 0.05;--> statement-breakpoint
CREATE INDEX "vulns_modified_idx" ON "vulnerabilities" USING btree ("modified_at" DESC NULLS LAST,"id");--> statement-breakpoint
CREATE INDEX "vulns_priority_idx" ON "vulnerabilities" USING btree ("priority","priority_score" DESC NULLS LAST,"id");--> statement-breakpoint
CREATE INDEX "vulns_severity_published_idx" ON "vulnerabilities" USING btree ("severity","published_at" DESC NULLS LAST,"id");--> statement-breakpoint
CREATE INDEX "vulns_epss_idx" ON "vulnerabilities" USING btree ("epss_score" DESC NULLS LAST,"id");
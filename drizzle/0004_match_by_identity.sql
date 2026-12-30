-- Matching on identity only: no component version, no per-pair verdict, distro releases as a whole.
UPDATE "notification_preferences" SET "in_app_threshold" = 'high' WHERE "in_app_threshold" = 'affected_exact';--> statement-breakpoint
UPDATE "notification_preferences" SET "email_threshold" = 'high' WHERE "email_threshold" = 'affected_exact';--> statement-breakpoint
DROP TABLE "version_evaluation_cache" CASCADE;--> statement-breakpoint
DROP INDEX "components_identity_idx";--> statement-breakpoint
-- Distro packages become one "os" component per (project, release): the oldest is kept, notes are merged.
UPDATE "components" SET "kind" = 'os', "name" = NULL WHERE "kind" = 'os-package';--> statement-breakpoint
-- Components that now share an identity (same release, or differing only by version): keep the oldest.
WITH dup AS (
  SELECT (array_agg("id" ORDER BY "created_at", "id"))[1] AS keep_id,
    array_agg("id") AS ids,
    string_agg(DISTINCT "notes", E'\n') AS merged_notes
  FROM "components"
  GROUP BY "project_id", "kind", coalesce("ecosystem", ''), coalesce("name", ''), coalesce("vendor", ''), coalesce("product", '')
  HAVING count(*) > 1
),
merged AS (
  UPDATE "components" c SET "notes" = dup.merged_notes FROM dup WHERE c."id" = dup.keep_id RETURNING c."id"
)
DELETE FROM "components" c USING dup WHERE c."id" = ANY(dup.ids) AND c."id" <> dup.keep_id;--> statement-breakpoint
CREATE UNIQUE INDEX "components_identity_idx" ON "components" USING btree ("project_id","kind",coalesce("ecosystem", ''),coalesce("name", ''),coalesce("vendor", ''),coalesce("product", ''));--> statement-breakpoint
-- Pairs ruled out by a version comparison no longer exist; the worker re-matches every component on start.
DELETE FROM "component_matches" WHERE "status" = 'not_affected';--> statement-breakpoint
UPDATE "components" SET "last_matched_at" = NULL;--> statement-breakpoint
ALTER TABLE "component_matches" DROP COLUMN "status";--> statement-breakpoint
ALTER TABLE "component_matches" DROP COLUMN "confidence";--> statement-breakpoint
ALTER TABLE "component_matches" DROP COLUMN "matched_by";--> statement-breakpoint
ALTER TABLE "component_matches" DROP COLUMN "fixed_version";--> statement-breakpoint
ALTER TABLE "component_matches" DROP COLUMN "evidence";--> statement-breakpoint
ALTER TABLE "component_matches" DROP COLUMN "last_evaluated_at";--> statement-breakpoint
ALTER TABLE "components" DROP COLUMN "version";--> statement-breakpoint
ALTER TABLE "components" DROP COLUMN "purl";

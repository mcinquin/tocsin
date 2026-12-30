-- The first sync now fetches the history by tiers, newest first (last 7 days, 30 days, 90 days,
-- one year, then year by year), with one progress per source: {"anchor", "coveredFrom"}.
-- Existing progress is carried over so an installed instance fetches nothing again.

-- NVD: the months covered (newest first, hence contiguous) become a history covered down to
-- the first day of the oldest month.
INSERT INTO "sync_state" ("source", "cursor")
SELECT 'nvd-history',
       json_build_object(
         'anchor', to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
         'coveredFrom', min("period") || '-01T00:00:00.000Z'
       )::text
FROM "backfill_coverage"
WHERE "source" = 'nvd'
HAVING count(*) > 0
ON CONFLICT ("source") DO NOTHING;
--> statement-breakpoint
-- GHSA: a backfill finished for every type is a complete history; an unfinished one (walked
-- oldest first) restarts with the tiers.
INSERT INTO "sync_state" ("source", "cursor")
SELECT 'ghsa-history',
       json_build_object(
         'anchor', to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
         'coveredFrom', '1970-01-01T00:00:00.000Z'
       )::text
WHERE (SELECT count(*) FROM "sync_state" WHERE "source" LIKE 'ghsa-backfill-%' AND "cursor" = 'done') = 3
ON CONFLICT ("source") DO NOTHING;
--> statement-breakpoint
DELETE FROM "sync_state" WHERE "source" LIKE 'ghsa-backfill-%';
--> statement-breakpoint
-- CVE List V5: {"url", "date", "processed", "done"} becomes the archive step of the new progress,
-- the recent tiers being considered done.
UPDATE "sync_state"
SET "cursor" = json_strip_nulls(json_build_object(
  'anchor', to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
  'recentDays', 30,
  'baseline', json_build_object('url', previous.old ->> 'url', 'date', previous.old ->> 'date', 'processed', coalesce((previous.old ->> 'processed')::int, 0)),
  'done', CASE WHEN (previous.old ->> 'done')::boolean THEN true END
))::text
FROM (SELECT "cursor"::jsonb AS old FROM "sync_state" WHERE "source" = 'cve5-backfill') AS previous
WHERE "source" = 'cve5-backfill' AND previous.old ? 'url';
--> statement-breakpoint
DROP TABLE "backfill_coverage" CASCADE;

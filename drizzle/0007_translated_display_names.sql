-- Display names now follow the reader's language: the bootstrap administrator keeps a fixed
-- name translated at display time, and a personal team stores its owner's name (shown as
-- "X's space" / "Espace de X"). The owner is the team's first owner.
UPDATE "user" SET "name" = 'Administrator'
WHERE "name" = 'Administrateur'
  AND "id" IN (SELECT "target_id" FROM "audit_log" WHERE "action" = 'admin.bootstrap');
--> statement-breakpoint
UPDATE "organization" AS o SET "name" = owner."name"
FROM (
  SELECT DISTINCT ON (m."organization_id") m."organization_id", u."name"
  FROM "member" AS m
  JOIN "user" AS u ON u."id" = m."user_id"
  WHERE m."role" = 'owner'
  ORDER BY m."organization_id", m."created_at", m."id"
) AS owner
WHERE owner."organization_id" = o."id"
  AND o."metadata" = '{"personal":true}';

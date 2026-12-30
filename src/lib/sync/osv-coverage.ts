import { eq } from "drizzle-orm";
import type { DbExecutor } from "@/lib/auth/db-types";
import { syncState } from "@/lib/db/schema";

/** sync_state key of an OSV ecosystem folder (`Debian:12` → folder `Debian`). */
export const osvCursorKey = (folder: string) => `osv:${folder}`;

/** OSV bucket folder of a distro ecosystem (the part before the first ":"). */
export const osvFolderOf = (ecosystem: string): string => ecosystem.split(":")[0]?.trim() ?? "";

/**
 * True when the OSV sync already covers this distro ecosystem (its folder cursor lists it).
 * A component of an uncovered ecosystem needs an `osv.sync` before matching can find anything.
 */
export async function isOsvEcosystemCovered(db: DbExecutor, ecosystem: string): Promise<boolean> {
  const eco = ecosystem.trim();
  const folder = osvFolderOf(eco);
  if (!folder) return false;
  const [row] = await db
    .select({ cursor: syncState.cursor })
    .from(syncState)
    .where(eq(syncState.source, osvCursorKey(folder)));
  if (!row?.cursor) return false;
  try {
    const parsed = JSON.parse(row.cursor) as { ecosystems?: unknown };
    return Array.isArray(parsed.ecosystems) && parsed.ecosystems.includes(eco);
  } catch {
    return false;
  }
}

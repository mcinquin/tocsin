import { z } from "zod";
import { getSession } from "@/lib/auth/guards";
import { getDb } from "@/lib/db/client";
import { PACKAGE_ECOSYSTEMS } from "@/lib/queries/labels";
import { suggestPackages, suggestProducts, SUGGESTION_LIMIT } from "@/lib/queries/projects";

const querySchema = z.discriminatedUnion("type", [
  z.object({ type: z.literal("package"), ecosystem: z.enum(PACKAGE_ECOSYSTEMS), q: z.string().max(100) }),
  z.object({ type: z.literal("product"), q: z.string().max(100) }),
]);

/**
 * Autocomplete for the component form (authenticated, at most SUGGESTION_LIMIT results).
 * `?type=package&ecosystem=npm&q=lod` → `{ items: [{ name }] }`;
 * `?type=product&q=http server` → `{ items: [{ vendor, product }] }`.
 * The dictionaries only hold public catalogue data (no tenant data).
 */
export async function GET(request: Request): Promise<Response> {
  const session = await getSession();
  if (!session) return Response.json({ error: "unauthorized" }, { status: 401 });
  const url = new URL(request.url);
  const parsed = querySchema.safeParse(Object.fromEntries(url.searchParams));
  if (!parsed.success) return Response.json({ error: "invalid" }, { status: 400 });

  const db = getDb();
  const headers = { "Cache-Control": "private, max-age=60" };
  if (parsed.data.type === "package") {
    const rows = await suggestPackages(db, parsed.data.ecosystem, parsed.data.q, SUGGESTION_LIMIT);
    return Response.json({ items: rows.map((r) => ({ name: r.name, vulnCount: r.vulnCount })) }, { headers });
  }
  const rows = await suggestProducts(db, parsed.data.q, SUGGESTION_LIMIT);
  return Response.json(
    { items: rows.map((r) => ({ vendor: r.vendor, product: r.product, vulnCount: r.vulnCount })) },
    { headers },
  );
}

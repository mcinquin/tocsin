import { randomUUID } from "node:crypto";
import type { Database } from "@/lib/db/client";
import { components, member, organization, projects, user } from "@/lib/db/schema";
import type { ComponentKind } from "@/lib/db/schema/app";
import { ingestRecords } from "@/lib/vuln/ingest";
import { normalizeCpeToken, normalizeEcosystem, normalizePackageName } from "@/lib/vuln/naming";
import { mergeVulnerabilities } from "@/lib/vuln/merge";
import type { NormalizedRecord } from "@/lib/vuln/types";

/** Test helpers (Vitest only) for matching / notification tests on PGlite. */

export async function createTeam(db: Database, name = `team-${randomUUID().slice(0, 8)}`): Promise<string> {
  const id = randomUUID();
  await db.insert(organization).values({ id, name, slug: name, createdAt: new Date() });
  return id;
}

export async function createProject(
  db: Database,
  organizationId: string,
  options: { name?: string; archived?: boolean } = {},
): Promise<string> {
  const [row] = await db
    .insert(projects)
    .values({
      organizationId,
      name: options.name ?? `project-${randomUUID().slice(0, 8)}`,
      archivedAt: options.archived ? new Date() : null,
    })
    .returning({ id: projects.id });
  if (!row) throw new Error("project not created");
  return row.id;
}

export async function createUser(
  db: Database,
  options: { teamId?: string; email?: string; name?: string } = {},
): Promise<string> {
  const id = randomUUID();
  const now = new Date();
  await db.insert(user).values({
    id,
    name: options.name ?? "Test User",
    email: options.email ?? `${id}@example.org`,
    emailVerified: true,
    role: "user",
    banned: false,
    createdAt: now,
    updatedAt: now,
  });
  if (options.teamId)
    await db
      .insert(member)
      .values({ id: randomUUID(), organizationId: options.teamId, userId: id, role: "member", createdAt: now });
  return id;
}

export interface ComponentInput {
  kind: ComponentKind;
  ecosystem?: string;
  name?: string;
  vendor?: string;
  product?: string;
}

/** Inserts a component with its names normalized, as the component form does. */
export async function createComponent(db: Database, projectId: string, input: ComponentInput): Promise<string> {
  const ecosystem = input.ecosystem
    ? input.kind === "package"
      ? normalizeEcosystem(input.ecosystem)
      : input.ecosystem
    : null;
  const [row] = await db
    .insert(components)
    .values({
      projectId,
      kind: input.kind,
      ecosystem,
      name: input.name && ecosystem ? normalizePackageName(ecosystem, input.name) : null,
      vendor: input.vendor ? normalizeCpeToken(input.vendor) : null,
      product: input.product ? normalizeCpeToken(input.product) : null,
    })
    .returning({ id: components.id });
  if (!row) throw new Error("component not created");
  return row.id;
}

/** Ingest + merge records, as the connectors do. Returns the canonical ids. */
export async function ingest(db: Database, records: NormalizedRecord[]): Promise<string[]> {
  const { touched } = await ingestRecords(db, records);
  await mergeVulnerabilities(db, touched);
  return touched;
}

/** Minimal NormalizedRecord. */
export const record = (
  over: Partial<NormalizedRecord> & Pick<NormalizedRecord, "source" | "sourceId">,
): NormalizedRecord => ({
  aliases: [],
  kind: "vulnerability",
  publishedAt: new Date("2024-01-01T00:00:00Z"),
  modifiedAt: new Date("2024-01-02T00:00:00Z"),
  ...over,
});

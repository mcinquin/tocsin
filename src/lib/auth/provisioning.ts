import { randomBytes, randomUUID } from "node:crypto";
import { and, eq, sql } from "drizzle-orm";
import { account, member, organization, user } from "@/lib/db/schema";
import type { DbExecutor } from "./db-types";
import type { GlobalRole, TeamRole } from "./roles";

/** Metadata stored on personal teams (`organization.metadata`). */
const PERSONAL_TEAM_METADATA = JSON.stringify({ personal: true });

/** SQL flag of a personal team, for queries that return a team name to display. */
export const isPersonalTeamSql = sql<boolean>`coalesce(${organization.metadata} = ${PERSONAL_TEAM_METADATA}, false)`;

/** True when an organization row is a user's personal team. */
export function isPersonalTeam(metadata: string | null | undefined): boolean {
  if (!metadata) return false;
  try {
    const parsed: unknown = JSON.parse(metadata);
    return typeof parsed === "object" && parsed !== null && (parsed as { personal?: unknown }).personal === true;
  } catch {
    return false;
  }
}

/** URL-safe slug from a team name, with a random suffix so it stays unique. */
export function makeTeamSlug(name: string): string {
  const base = name
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40);
  return `${base || "equipe"}-${randomBytes(4).toString("hex")}`;
}

/** Normalized form of an e-mail address (accounts are unique case-insensitively). */
export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

/** Find a user id by e-mail, case-insensitively. */
export async function findUserIdByEmail(db: DbExecutor, email: string): Promise<string | null> {
  const [row] = await db
    .select({ id: user.id })
    .from(user)
    .where(sql`lower(${user.email}) = ${normalizeEmail(email)}`)
    .limit(1);
  return row?.id ?? null;
}

/** Create a team and make `ownerId` its owner (manual membership). */
export async function insertTeam(
  db: DbExecutor,
  input: { name: string; ownerId: string; personal?: boolean },
): Promise<{ id: string; slug: string }> {
  const id = randomUUID();
  const slug = makeTeamSlug(input.name);
  await db.insert(organization).values({
    id,
    name: input.name,
    slug,
    createdAt: new Date(),
    metadata: input.personal ? PERSONAL_TEAM_METADATA : null,
  });
  await db.insert(member).values({
    id: randomUUID(),
    organizationId: id,
    userId: input.ownerId,
    role: "owner",
    source: "manual",
    createdAt: new Date(),
  });
  return { id, slug };
}

/** Add a membership row unless the user is already a member. Returns false when it already existed. */
export async function insertMembership(
  db: DbExecutor,
  input: { organizationId: string; userId: string; role: TeamRole; source: "manual" | "ldap" },
): Promise<boolean> {
  const [existing] = await db
    .select({ id: member.id })
    .from(member)
    .where(and(eq(member.organizationId, input.organizationId), eq(member.userId, input.userId)))
    .limit(1);
  if (existing) return false;
  await db.insert(member).values({ id: randomUUID(), ...input, createdAt: new Date() });
  return true;
}

export interface NewUserInput {
  email: string;
  name: string;
  role: GlobalRole;
  emailVerified?: boolean;
  /** Better Auth account row: `credential` (local password) or `ldap`. */
  account: { providerId: "credential"; passwordHash: string } | { providerId: "ldap"; accountId: string };
}

/**
 * Insert a user, its Better Auth account row and its personal team (owner) using the Better Auth
 * schema directly. Call it inside a transaction so the whole provisioning is atomic.
 * The e-mail must not already exist (checked by the caller; the unique index is the last guard).
 */
export async function insertUserWithPersonalTeam(
  db: DbExecutor,
  input: NewUserInput,
): Promise<{ userId: string; personalTeamId: string }> {
  const userId = randomUUID();
  const now = new Date();
  await db.insert(user).values({
    id: userId,
    name: input.name,
    email: normalizeEmail(input.email),
    emailVerified: input.emailVerified ?? false,
    role: input.role,
    banned: false,
    createdAt: now,
    updatedAt: now,
  });
  await db.insert(account).values({
    id: randomUUID(),
    userId,
    providerId: input.account.providerId,
    // Better Auth convention: the credential account id is the user id.
    accountId: input.account.providerId === "credential" ? userId : input.account.accountId,
    password: input.account.providerId === "credential" ? input.account.passwordHash : null,
    createdAt: now,
    updatedAt: now,
  });
  // A personal team stores its owner's name; the interface words it in the reader's language.
  const team = await insertTeam(db, { name: input.name, ownerId: userId, personal: true });
  return { userId, personalTeamId: team.id };
}

/** Keep a user's personal team (the one they first owned) named after them, e.g. after an LDAP rename. */
export async function renamePersonalTeam(db: DbExecutor, userId: string, name: string): Promise<void> {
  const firstOwner = sql`(select m.user_id from member m where m.organization_id = ${organization.id} and m.role = 'owner' order by m.created_at, m.id limit 1)`;
  await db
    .update(organization)
    .set({ name })
    .where(and(isPersonalTeamSql, sql`${firstOwner} = ${userId}`));
}

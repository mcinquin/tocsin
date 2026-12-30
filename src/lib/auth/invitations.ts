import { createHash, randomBytes } from "node:crypto";
import { and, desc, eq, gt, isNull, sql } from "drizzle-orm";
import { accountInvitations, organization, user } from "@/lib/db/schema";
import { getEnv } from "@/lib/env";
import { writeAudit } from "./audit";
import type { DbExecutor } from "./db-types";
import {
  findUserIdByEmail,
  insertMembership,
  insertUserWithPersonalTeam,
  isPersonalTeamSql,
  normalizeEmail,
} from "./provisioning";
import type { TeamRole } from "./roles";
import type { Database } from "@/lib/db/client";

/** Account invitations expire after 7 days. */
export const INVITATION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;

export type InvitationErrorCode = "invalid" | "user_exists" | "team_not_found";

/** Domain error for account invitations; `code` drives the UI message. */
export class InvitationError extends Error {
  constructor(readonly code: InvitationErrorCode) {
    super(`Invitation error: ${code}`);
    this.name = "InvitationError";
  }
}

/** A fresh invitation token: 32 random bytes, base64url (43 characters). Never stored in clear. */
export function generateInvitationToken(): string {
  return randomBytes(32).toString("base64url");
}

/** SHA-256 (hex) of an invitation token, the only form stored in the database. */
export function hashInvitationToken(token: string): string {
  return createHash("sha256").update(token, "utf8").digest("hex");
}

/** Absolute link sent to the invitee (`/invite/<token>`). Exposed for the phase-2 mailer. */
export function buildInvitationLink(token: string, baseUrl: string = getEnv().BETTER_AUTH_URL): string {
  return new URL(`/invite/${encodeURIComponent(token)}`, baseUrl).toString();
}

export interface CreatedInvitation {
  id: string;
  email: string;
  token: string;
  link: string;
  expiresAt: Date;
}

/**
 * Create a local-account invitation. Authorization (global admin, or owner/admin of the target
 * team) is the caller's job. Older pending invitations for the same e-mail and team are revoked so
 * only one link stays valid.
 */
export async function createAccountInvitation(
  db: Database,
  input: {
    email: string;
    organizationId: string | null;
    role: TeamRole;
    invitedBy: string;
    now?: Date;
    baseUrl?: string;
  },
): Promise<CreatedInvitation> {
  const email = normalizeEmail(input.email);
  const now = input.now ?? new Date();
  const token = generateInvitationToken();
  const expiresAt = new Date(now.getTime() + INVITATION_TTL_MS);

  const id = await db.transaction(async (tx) => {
    if (await findUserIdByEmail(tx, email)) throw new InvitationError("user_exists");
    if (input.organizationId) {
      const [team] = await tx
        .select({ id: organization.id })
        .from(organization)
        .where(eq(organization.id, input.organizationId))
        .limit(1);
      if (!team) throw new InvitationError("team_not_found");
    }
    await tx
      .update(accountInvitations)
      .set({ revokedAt: now })
      .where(
        and(
          sql`lower(${accountInvitations.email}) = ${email}`,
          input.organizationId
            ? eq(accountInvitations.organizationId, input.organizationId)
            : isNull(accountInvitations.organizationId),
          isNull(accountInvitations.usedAt),
          isNull(accountInvitations.revokedAt),
        ),
      );
    const [row] = await tx
      .insert(accountInvitations)
      .values({
        email,
        tokenHash: hashInvitationToken(token),
        organizationId: input.organizationId,
        role: input.role,
        invitedBy: input.invitedBy,
        expiresAt,
        createdAt: now,
      })
      .returning({ id: accountInvitations.id });
    if (!row) throw new Error("Failed to create invitation");
    await writeAudit(tx, {
      actorUserId: input.invitedBy,
      action: "invitation.create",
      targetType: "account_invitation",
      targetId: row.id,
      meta: { email, organizationId: input.organizationId, role: input.role },
    });
    return row.id;
  });

  return { id, email, token, link: buildInvitationLink(token, input.baseUrl), expiresAt };
}

export interface PendingInvitation {
  id: string;
  email: string;
  organizationId: string | null;
  teamName: string | null;
  /** The invited team is a personal team (its name is its owner's: see `teamDisplayName`). */
  isPersonalTeam: boolean;
  role: TeamRole;
  expiresAt: Date;
}

/** The pending (unused, unrevoked, unexpired) invitation matching a clear token, or null. */
export async function findPendingInvitation(
  db: DbExecutor,
  token: string,
  now: Date = new Date(),
): Promise<PendingInvitation | null> {
  if (!TOKEN_PATTERN.test(token)) return null;
  const [row] = await db
    .select({
      id: accountInvitations.id,
      email: accountInvitations.email,
      organizationId: accountInvitations.organizationId,
      teamName: organization.name,
      isPersonalTeam: isPersonalTeamSql,
      role: accountInvitations.role,
      expiresAt: accountInvitations.expiresAt,
    })
    .from(accountInvitations)
    .leftJoin(organization, eq(organization.id, accountInvitations.organizationId))
    .where(
      and(
        eq(accountInvitations.tokenHash, hashInvitationToken(token)),
        isNull(accountInvitations.usedAt),
        isNull(accountInvitations.revokedAt),
        gt(accountInvitations.expiresAt, now),
      ),
    )
    .limit(1);
  return row ?? null;
}

/**
 * Consume an invitation and create the local account atomically: the invitation is claimed with a
 * conditional UPDATE (single use even under concurrency), then the user, its credential account,
 * its personal team and the invited team membership are inserted in the same transaction.
 * `passwordHash` must come from Better Auth's hasher so the user can sign in with it.
 */
export async function acceptAccountInvitation(
  db: Database,
  input: { token: string; name: string; passwordHash: string; now?: Date },
): Promise<{ userId: string; email: string }> {
  if (!TOKEN_PATTERN.test(input.token)) throw new InvitationError("invalid");
  const now = input.now ?? new Date();

  return db.transaction(async (tx) => {
    const [invitation] = await tx
      .update(accountInvitations)
      .set({ usedAt: now })
      .where(
        and(
          eq(accountInvitations.tokenHash, hashInvitationToken(input.token)),
          isNull(accountInvitations.usedAt),
          isNull(accountInvitations.revokedAt),
          gt(accountInvitations.expiresAt, now),
        ),
      )
      .returning();
    if (!invitation) throw new InvitationError("invalid");
    if (await findUserIdByEmail(tx, invitation.email)) throw new InvitationError("user_exists");

    const { userId } = await insertUserWithPersonalTeam(tx, {
      email: invitation.email,
      name: input.name,
      role: "user",
      // The invitee proved control of the mailbox the link was sent to (or got it from an admin).
      emailVerified: true,
      account: { providerId: "credential", passwordHash: input.passwordHash },
    });
    if (invitation.organizationId) {
      await insertMembership(tx, {
        organizationId: invitation.organizationId,
        userId,
        role: invitation.role,
        source: "manual",
      });
    }
    await writeAudit(tx, {
      actorUserId: userId,
      action: "invitation.accept",
      targetType: "account_invitation",
      targetId: invitation.id,
      meta: { email: invitation.email, organizationId: invitation.organizationId, role: invitation.role },
    });
    return { userId, email: invitation.email };
  });
}

/** Revoke a pending invitation. Returns false when it was already used, revoked or missing. */
export async function revokeAccountInvitation(
  db: Database,
  input: { id: string; actorUserId: string; now?: Date },
): Promise<boolean> {
  return db.transaction(async (tx) => {
    const [row] = await tx
      .update(accountInvitations)
      .set({ revokedAt: input.now ?? new Date() })
      .where(
        and(
          eq(accountInvitations.id, input.id),
          isNull(accountInvitations.usedAt),
          isNull(accountInvitations.revokedAt),
        ),
      )
      .returning({ id: accountInvitations.id, email: accountInvitations.email });
    if (!row) return false;
    await writeAudit(tx, {
      actorUserId: input.actorUserId,
      action: "invitation.revoke",
      targetType: "account_invitation",
      targetId: row.id,
      meta: { email: row.email },
    });
    return true;
  });
}

export type InvitationStatus = "pending" | "used" | "revoked" | "expired";

export interface InvitationListItem {
  id: string;
  email: string;
  organizationId: string | null;
  teamName: string | null;
  /** The invited team is a personal team (its name is its owner's: see `teamDisplayName`). */
  isPersonalTeam: boolean;
  role: TeamRole;
  status: InvitationStatus;
  invitedByName: string | null;
  createdAt: Date;
  expiresAt: Date;
}

/** Invitations, newest first, optionally restricted to one team. */
export async function listAccountInvitations(
  db: DbExecutor,
  options: { organizationId?: string; limit?: number; now?: Date } = {},
): Promise<InvitationListItem[]> {
  const now = options.now ?? new Date();
  const rows = await db
    .select({
      id: accountInvitations.id,
      email: accountInvitations.email,
      organizationId: accountInvitations.organizationId,
      teamName: organization.name,
      isPersonalTeam: isPersonalTeamSql,
      role: accountInvitations.role,
      usedAt: accountInvitations.usedAt,
      revokedAt: accountInvitations.revokedAt,
      invitedByName: user.name,
      createdAt: accountInvitations.createdAt,
      expiresAt: accountInvitations.expiresAt,
    })
    .from(accountInvitations)
    .leftJoin(organization, eq(organization.id, accountInvitations.organizationId))
    .leftJoin(user, eq(user.id, accountInvitations.invitedBy))
    .where(options.organizationId ? eq(accountInvitations.organizationId, options.organizationId) : undefined)
    .orderBy(desc(accountInvitations.createdAt))
    .limit(options.limit ?? 100);
  return rows.map(({ usedAt, revokedAt, ...row }) => ({
    ...row,
    status: usedAt ? "used" : revokedAt ? "revoked" : row.expiresAt <= now ? "expired" : "pending",
  }));
}

import { eq } from "drizzle-orm";
import type { Database } from "@/lib/db/client";
import { isPersonalTeamSql } from "@/lib/auth/provisioning";
import { organization, user } from "@/lib/db/schema";
import { getEnv, type Env } from "@/lib/env";
import { logger } from "@/lib/logger";
import { queueEmail, SENSITIVE_DEDUPE_PREFIX } from "./outbox";
import { renderInvitationEmail } from "./templates";
import { isEmailEnabled } from "./transport";

export interface InvitationEmailInput {
  invitationId: string;
  email: string;
  /** Absolute invitation link (contains the clear token: never log it). */
  link: string;
  expiresAt: Date;
  organizationId?: string | null;
  role?: string | null;
  invitedBy?: string | null;
}

/**
 * Queues the account-invitation e-mail when SMTP is configured (no-op otherwise).
 * The outbox body is scrubbed once the message is sent (see `processOutbox`).
 * @returns true when an e-mail was queued.
 */
export async function queueInvitationEmail(
  db: Database,
  input: InvitationEmailInput,
  env: Pick<Env, "SMTP_HOST" | "DEFAULT_LOCALE"> = getEnv(),
): Promise<boolean> {
  if (!isEmailEnabled(env)) return false;
  const [team] = input.organizationId
    ? await db
        .select({ name: organization.name, isPersonal: isPersonalTeamSql })
        .from(organization)
        .where(eq(organization.id, input.organizationId))
        .limit(1)
    : [];
  const [inviter] = input.invitedBy
    ? await db.select({ name: user.name }).from(user).where(eq(user.id, input.invitedBy)).limit(1)
    : [];
  const rendered = renderInvitationEmail({
    link: input.link,
    expiresAt: input.expiresAt,
    team: team ?? null,
    role: input.organizationId ? (input.role ?? null) : null,
    inviterName: inviter?.name ?? null,
    // The invitee has no account yet, hence no saved language.
    locale: env.DEFAULT_LOCALE,
  });
  return queueEmail(db, { dedupeKey: `${SENSITIVE_DEDUPE_PREFIX}${input.invitationId}`, to: input.email, ...rendered });
}

/**
 * Same as `queueInvitationEmail` but never throws (for Server Actions: the invitation link is still
 * shown to the admin). Logs failures without the link or token.
 */
export async function tryQueueInvitationEmail(db: Database, input: InvitationEmailInput): Promise<boolean> {
  try {
    return await queueInvitationEmail(db, input);
  } catch (error) {
    logger.warn(
      { err: error instanceof Error ? error.message : String(error), invitationId: input.invitationId },
      "failed to queue invitation e-mail",
    );
    return false;
  }
}

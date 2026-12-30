import { and, asc, eq, lte } from "drizzle-orm";
import type { DbExecutor } from "@/lib/auth/db-types";
import type { Database } from "@/lib/db/client";
import { accountInvitations, emailOutbox } from "@/lib/db/schema";
import type { MailTransport } from "./transport";

/** Delay before attempt n+1 after n failed attempts (1, 5, 30 min, 2 h, 12 h). */
export const RETRY_DELAYS_MS = [60_000, 5 * 60_000, 30 * 60_000, 2 * 3_600_000, 12 * 3_600_000] as const;
/** A message is marked `failed` after this many attempts. */
export const MAX_ATTEMPTS = 6;
/**
 * A message is claimed (its `next_attempt_at` pushed this far ahead) right before it is sent, so
 * overlapping runs skip it. If the process dies mid-send the message becomes due again after the lease.
 */
export const CLAIM_LEASE_MS = 10 * 60_000;
/** Messages whose body must not stay at rest once sent (they contain a secret link). */
export const SENSITIVE_DEDUPE_PREFIX = "invitation:";

export interface QueuedEmail {
  /** Deterministic key: the same logical e-mail is queued at most once. */
  dedupeKey: string;
  to: string;
  subject: string;
  text: string;
  html?: string | null;
  userId?: string | null;
}

/**
 * Adds an e-mail to the transactional outbox (sent by the `notify.email` job).
 * Idempotent on `dedupeKey`.
 * @returns true when a row was inserted, false when the key already existed.
 */
export async function queueEmail(db: DbExecutor, email: QueuedEmail, now: Date = new Date()): Promise<boolean> {
  const rows = await db
    .insert(emailOutbox)
    .values({
      dedupeKey: email.dedupeKey,
      to: email.to,
      subject: email.subject,
      text: email.text,
      html: email.html ?? null,
      userId: email.userId ?? null,
      nextAttemptAt: now,
      createdAt: now,
    })
    .onConflictDoNothing({ target: emailOutbox.dedupeKey })
    .returning({ id: emailOutbox.id });
  return rows.length > 0;
}

/** Next attempt time after `attempts` failed attempts, or null when the message must be marked failed. */
export function nextAttemptAfter(attempts: number, now: Date): Date | null {
  if (attempts >= MAX_ATTEMPTS) return null;
  const delay = RETRY_DELAYS_MS[Math.min(attempts, RETRY_DELAYS_MS.length) - 1] ?? RETRY_DELAYS_MS[0];
  return new Date(now.getTime() + delay);
}

export interface OutboxRunResult {
  sent: number;
  retried: number;
  failed: number;
}

/** SMTP codes of a misconfigured or temporarily refused login: worth retrying once an admin fixes it. */
const RETRYABLE_5XX = new Set([530, 534, 535, 538]);

/**
 * True for a permanent SMTP rejection (5xx reply, e.g. 550 unknown mailbox, 553 bad address):
 * retrying cannot succeed, so the message fails at once. Authentication codes are excluded.
 */
export function isPermanentSmtpError(error: unknown): boolean {
  const code =
    typeof error === "object" && error !== null && "responseCode" in error ? Number(error.responseCode) : NaN;
  return code >= 500 && code < 600 && !RETRYABLE_5XX.has(code);
}

const errorText = (error: unknown) =>
  (error instanceof Error ? error.message : String(error)).replace(/\s+/g, " ").slice(0, 500);

/**
 * Sends due `pending` messages (next_attempt_at <= now), oldest first. A failure schedules a retry
 * with exponential backoff; after MAX_ATTEMPTS the message becomes `failed`.
 * Bodies of sensitive messages (invitations) are scrubbed once sent.
 * Safe to run concurrently: each message is claimed atomically before sending (see `CLAIM_LEASE_MS`).
 */
export async function processOutbox(
  db: Database,
  options: { transport: MailTransport; from: string; now?: Date; limit?: number },
): Promise<OutboxRunResult> {
  const now = options.now ?? new Date();
  const result: OutboxRunResult = { sent: 0, retried: 0, failed: 0 };
  const due = await db
    .select()
    .from(emailOutbox)
    .where(and(eq(emailOutbox.status, "pending"), lte(emailOutbox.nextAttemptAt, now)))
    .orderBy(asc(emailOutbox.nextAttemptAt), asc(emailOutbox.id))
    .limit(options.limit ?? 50);

  for (const message of due) {
    const attempts = message.attempts + 1;
    const pendingRow = and(eq(emailOutbox.id, message.id), eq(emailOutbox.status, "pending"));
    // Atomic claim: only one run moves a still-due row forward; the others skip it.
    const [claimed] = await db
      .update(emailOutbox)
      .set({ nextAttemptAt: new Date(now.getTime() + CLAIM_LEASE_MS) })
      .where(and(pendingRow, lte(emailOutbox.nextAttemptAt, now)))
      .returning({ id: emailOutbox.id });
    if (!claimed) continue;
    // An invitation revoked, used or expired after queueing must not be mailed.
    if (message.dedupeKey.startsWith(SENSITIVE_DEDUPE_PREFIX)) {
      const invitationId = message.dedupeKey.slice(SENSITIVE_DEDUPE_PREFIX.length);
      const [invitation] = await db
        .select({
          usedAt: accountInvitations.usedAt,
          revokedAt: accountInvitations.revokedAt,
          expiresAt: accountInvitations.expiresAt,
        })
        .from(accountInvitations)
        .where(eq(accountInvitations.id, invitationId));
      if (!invitation || invitation.usedAt || invitation.revokedAt || invitation.expiresAt <= now) {
        await db
          .update(emailOutbox)
          .set({
            status: "failed",
            attempts,
            lastError: "invitation no longer valid",
            text: "[content removed]",
            html: null,
          })
          .where(pendingRow);
        result.failed++;
        continue;
      }
    }
    try {
      await options.transport.sendMail({
        from: options.from,
        to: message.to,
        subject: message.subject,
        text: message.text,
        ...(message.html ? { html: message.html } : {}),
      });
      const isSensitive = message.dedupeKey.startsWith(SENSITIVE_DEDUPE_PREFIX);
      await db
        .update(emailOutbox)
        .set({
          status: "sent",
          attempts,
          sentAt: new Date(),
          lastError: null,
          ...(isSensitive ? { text: "[content removed after sending]", html: null } : {}),
        })
        .where(pendingRow);
      result.sent++;
    } catch (error) {
      const next = isPermanentSmtpError(error) ? null : nextAttemptAfter(attempts, now);
      const scrub = message.dedupeKey.startsWith(SENSITIVE_DEDUPE_PREFIX)
        ? { text: "[content removed]", html: null }
        : {};
      await db
        .update(emailOutbox)
        .set(
          next
            ? { attempts, nextAttemptAt: next, lastError: errorText(error) }
            : { attempts, status: "failed", lastError: errorText(error), ...scrub },
        )
        .where(pendingRow);
      if (next) result.retried++;
      else result.failed++;
    }
  }
  return result;
}

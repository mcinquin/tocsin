import { getTransport, isEmailEnabled, processOutbox, type MailTransport } from "@/lib/email";
import { sendDailyDigests } from "@/lib/notifications";
import { defineJob, QUEUES, type JobContext, type JobDefinition } from "./types";

/** Sends due outbox e-mails. Exported for tests (transport injection). */
export async function runNotifyEmail(ctx: JobContext, transport?: MailTransport) {
  if (!isEmailEnabled(ctx.env)) {
    ctx.log.debug("SMTP not configured: outbox left pending");
    return null;
  }
  const result = await processOutbox(ctx.db, {
    transport: transport ?? getTransport(ctx.env),
    from: ctx.env.SMTP_FROM,
  });
  if (result.sent + result.retried + result.failed > 0) ctx.log.info(result, "outbox processed");
  if (result.failed > 0) ctx.log.warn({ failed: result.failed }, "e-mails permanently failed");
  return result;
}

/** Every 2 minutes: send pending e-mails (backoff 1, 5, 30 min, 2 h, 12 h; failed after 6 attempts). */
export const notifyEmailJob = defineJob({
  queue: QUEUES.notifyEmail,
  cron: "*/2 * * * *",
  policy: "stately",
  retryLimit: 0,
  expireInSeconds: 600,
  handler: async (_data, ctx) => {
    await runNotifyEmail(ctx);
  },
});

/** Daily at 07:00 UTC: digest e-mail for users in `daily` mode. */
export const emailDigestJob = defineJob({
  queue: QUEUES.emailDigest,
  cron: "0 7 * * *",
  policy: "stately",
  retryLimit: 2,
  expireInSeconds: 1800,
  handler: async (_data, ctx) => {
    const result = await sendDailyDigests(ctx.db, { env: ctx.env });
    ctx.log.info(result, "daily digests queued");
  },
});

export const notifyJobs: JobDefinition[] = [notifyEmailJob, emailDigestJob];

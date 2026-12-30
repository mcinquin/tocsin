import { createTransport } from "nodemailer";
import type { Env } from "@/lib/env";

/** Minimal mail transport contract (a nodemailer Transporter satisfies it; tests inject a fake). */
export interface MailTransport {
  sendMail(message: {
    from: string;
    to: string;
    subject: string;
    text: string;
    html?: string;
    headers?: Record<string, string>;
  }): Promise<unknown>;
}

/** E-mail is enabled when SMTP_HOST is configured. */
export function isEmailEnabled(env: Pick<Env, "SMTP_HOST">): boolean {
  return Boolean(env.SMTP_HOST?.trim());
}

let cached: { key: string; transport: MailTransport } | undefined;

/**
 * Lazily created nodemailer SMTP transport (memoized per SMTP configuration).
 * `SMTP_SECURE=true` ⇒ implicit TLS (port 465); otherwise STARTTLS is used when the server offers it.
 * @throws Error when SMTP is not configured.
 */
export function getTransport(
  env: Pick<Env, "SMTP_HOST" | "SMTP_PORT" | "SMTP_SECURE" | "SMTP_USER" | "SMTP_PASSWORD">,
): MailTransport {
  const host = env.SMTP_HOST?.trim();
  if (!host) throw new Error("SMTP is not configured (SMTP_HOST is empty)");
  const key = JSON.stringify([host, env.SMTP_PORT, env.SMTP_SECURE, env.SMTP_USER ?? null, env.SMTP_PASSWORD ?? null]);
  if (cached?.key === key) return cached.transport;
  const transport = createTransport({
    host,
    port: env.SMTP_PORT,
    secure: env.SMTP_SECURE,
    ...(env.SMTP_USER ? { auth: { user: env.SMTP_USER, pass: env.SMTP_PASSWORD ?? "" } } : {}),
    connectionTimeout: 30_000,
    greetingTimeout: 30_000,
    socketTimeout: 60_000,
  });
  cached = { key, transport };
  return transport;
}

/** Test helper: forget the memoized transport. */
export function resetTransportCache(): void {
  cached = undefined;
}

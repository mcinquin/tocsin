import path from "node:path";

/**
 * Settings and helpers for the integration tests (`*.integration.test.ts`, `npm run test:integration`).
 * Defaults match `docker-compose.test.yml`; override with the `IT_*` environment variables.
 */

const ROOT = path.resolve(import.meta.dirname, "../../..");

export const IT = {
  ldapUrl: process.env.IT_LDAP_URL ?? "ldap://127.0.0.1:13389",
  /** Must use a name present in the server certificate SAN (localhost, openldap, 127.0.0.1). */
  ldapsUrl: process.env.IT_LDAPS_URL ?? "ldaps://localhost:16636",
  ldapCaFile: process.env.IT_LDAP_CA_FILE ?? path.join(ROOT, "test/integration/tls/out/ca.pem"),
  ldapSuffix: "dc=example,dc=org",
  ldapAdminDn: "cn=admin,dc=example,dc=org",
  ldapAdminPassword: "admin-secret",
  ldapServiceDn: "cn=readonly,dc=example,dc=org",
  ldapServicePassword: "readonly-secret",
  smtpHost: process.env.IT_SMTP_HOST ?? "127.0.0.1",
  smtpPort: Number(process.env.IT_SMTP_PORT ?? 11025),
  mailpitUrl: process.env.IT_MAILPIT_URL ?? "http://127.0.0.1:18025",
} as const;

export interface MailpitAddress {
  Name: string;
  Address: string;
}

export interface MailpitSummary {
  ID: string;
  From: MailpitAddress;
  To: MailpitAddress[];
  Cc: MailpitAddress[] | null;
  Bcc: MailpitAddress[] | null;
  Subject: string;
}

export interface MailpitMessage extends MailpitSummary {
  Text: string;
  HTML: string;
}

async function mailpit<T>(pathname: string, init?: RequestInit): Promise<T> {
  const response = await fetch(new URL(pathname, IT.mailpitUrl), init);
  if (!response.ok) throw new Error(`Mailpit ${init?.method ?? "GET"} ${pathname}: HTTP ${response.status}`);
  const type = response.headers.get("content-type") ?? "";
  return (type.includes("json") ? await response.json() : await response.text()) as T;
}

/** Mailpit HTTP API client (https://mailpit.axllent.org/docs/api-v1/). */
export const mailpitApi = {
  async list(): Promise<MailpitSummary[]> {
    return (await mailpit<{ messages: MailpitSummary[] }>("/api/v1/messages?limit=500")).messages;
  },
  get: (id: string) => mailpit<MailpitMessage>(`/api/v1/message/${id}`),
  headers: (id: string) => mailpit<Record<string, string[]>>(`/api/v1/message/${id}/headers`),
  raw: (id: string) => mailpit<string>(`/api/v1/message/${id}/raw`),
  async deleteAll(): Promise<void> {
    await mailpit("/api/v1/messages", { method: "DELETE" });
  },
  /** Configure SMTP chaos triggers (e.g. `{ Recipient: { ErrorCode: 451, Probability: 100 } }`); `{}` resets. */
  async chaos(
    triggers: Partial<Record<"Sender" | "Recipient" | "Authentication", { ErrorCode: number; Probability: number }>>,
  ): Promise<void> {
    const off = { ErrorCode: 451, Probability: 0 };
    await mailpit("/api/v1/chaos", {
      method: "PUT",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ Sender: off, Recipient: off, Authentication: off, ...triggers }),
    });
  },
  /** Waits until at least `count` messages are stored (SMTP delivery to the store is asynchronous). */
  async waitFor(count: number, timeoutMs = 5_000): Promise<MailpitSummary[]> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const messages = await mailpitApi.list();
      if (messages.length >= count || Date.now() > deadline) return messages;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  },
};

/** Milliseconds taken by `fn`, with its settled outcome. */
export async function timed<T>(fn: () => Promise<T>): Promise<{ ms: number; result?: T; error?: unknown }> {
  const start = performance.now();
  try {
    const result = await fn();
    return { ms: performance.now() - start, result };
  } catch (error) {
    return { ms: performance.now() - start, error };
  }
}

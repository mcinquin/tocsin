import { z } from "zod";
import { LOCALES } from "@/i18n/locales";

const optionalString = z
  .string()
  .trim()
  .transform((value) => (value === "" ? undefined : value))
  .optional();

const booleanString = z
  .enum(["true", "false", "1", "0", ""])
  .optional()
  .transform((value) => value === "true" || value === "1");

/** Retention period in days; 0 keeps the rows forever. */
const retentionDays = (days: number) => z.coerce.number().int().min(0).max(36500).default(days);

/** Comma-separated IPs / CIDR ranges of trusted reverse proxies. */
const ipOrCidr = z.union([z.ipv4(), z.ipv6(), z.cidrv4(), z.cidrv6()]);
const ipList = z
  .string()
  .optional()
  .transform((value) =>
    (value ?? "")
      .split(",")
      .map((item) => item.trim())
      .filter(Boolean),
  )
  .pipe(z.array(ipOrCidr));

/**
 * Environment schema shared by the web app and the worker.
 * Optional integrations (NVD key, GitHub token, SMTP, LDAP) stay undefined when unset.
 */
const envSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  DATABASE_URL: z.string().url().default("postgres://tocsin:tocsin@localhost:5432/tocsin"),
  LOG_LEVEL: z.enum(["fatal", "error", "warn", "info", "debug", "trace"]).default("info"),
  /** Language of visitors whose browser asks for none of the supported ones, and of e-mails to users who never chose one. */
  DEFAULT_LOCALE: z.enum(LOCALES).default("en"),

  // Auth
  BETTER_AUTH_SECRET: z.string().min(32).default("dev-only-secret-change-me-32chars-minimum"),
  BETTER_AUTH_URL: z.string().url().default("http://localhost:3000"),
  ADMIN_EMAIL: optionalString,
  ADMIN_PASSWORD: optionalString,
  /** Request header holding the client IP, set (overwritten) by the reverse proxy. See docs/deployment.md. */
  TRUSTED_PROXY_IP_HEADER: z
    .string()
    .trim()
    .toLowerCase()
    .regex(/^[a-z0-9-]+$/, "must be a header name such as x-real-ip")
    .optional(),
  /** Proxies allowed to append to TRUSTED_PROXY_IP_HEADER (multi-hop X-Forwarded-For chains). */
  TRUSTED_PROXIES: ipList,

  // LDAP (enabled when LDAP_URL is set)
  LDAP_URL: optionalString,
  LDAP_BIND_DN: optionalString,
  LDAP_BIND_PASSWORD: optionalString,
  LDAP_USER_BASE_DN: optionalString,
  LDAP_USER_FILTER: z
    .string()
    .default("(&(objectClass=person)(|(uid={{username}})(sAMAccountName={{username}})(mail={{username}})))"),
  LDAP_GROUP_BASE_DN: optionalString,
  LDAP_GROUP_FILTER: z.string().default("(|(member={{dn}})(uniqueMember={{dn}})(memberUid={{username}}))"),
  LDAP_USE_MEMBER_OF: booleanString,
  LDAP_TLS_REJECT_UNAUTHORIZED: z.enum(["true", "false"]).default("true"),
  /** PEM file of a private CA trusted for ldaps:// (in addition to the system store). */
  LDAP_TLS_CA_FILE: optionalString,
  /** Per-operation LDAP timeout, so a hung directory cannot block sign-ins for long. */
  LDAP_TIMEOUT_SECONDS: z.coerce.number().int().min(1).max(60).default(10),
  LDAP_SESSION_HOURS: z.coerce.number().int().min(1).max(168).default(8),

  // Sources
  NVD_API_KEY: optionalString,
  GITHUB_TOKEN: optionalString,
  /** First sync: years of history fetched by NVD, GitHub Advisories and CVE List V5; 0 = everything since 1999. */
  SYNC_HISTORY_YEARS: z.coerce.number().int().min(0).max(100).default(0),
  /** Worker: do not run nor schedule any source sync (offline instances, end-to-end tests). */
  SYNC_DISABLED: booleanString,

  // E-mail (enabled when SMTP_HOST is set)
  SMTP_HOST: optionalString,
  SMTP_PORT: z.coerce.number().int().default(587),
  SMTP_SECURE: booleanString,
  SMTP_USER: optionalString,
  SMTP_PASSWORD: optionalString,
  SMTP_FROM: z.string().default("tocsin <tocsin@localhost>"),

  // Data retention (days, purged daily by the `maintenance.purge` job; 0 = keep forever)
  RETENTION_SYNC_RUNS_DAYS: retentionDays(90),
  RETENTION_EPSS_HISTORY_DAYS: retentionDays(400),
  RETENTION_READ_NOTIFICATIONS_DAYS: retentionDays(180),
  RETENTION_EMAIL_OUTBOX_DAYS: retentionDays(30),
  RETENTION_AUDIT_LOG_DAYS: retentionDays(365),
});

export type Env = z.infer<typeof envSchema>;

let cached: Env | undefined;

/** Parse and memoize process.env. Throws a readable error on invalid configuration. */
export function getEnv(): Env {
  if (cached) return cached;
  // Treat empty values (`KEY=` in .env) as unset so defaults apply.
  const raw = Object.fromEntries(
    Object.entries(process.env).filter(([, value]) => value !== undefined && value.trim() !== ""),
  );
  const parsed = envSchema.safeParse(raw);
  if (!parsed.success) {
    const issues = parsed.error.issues.map((issue) => `${issue.path.join(".")}: ${issue.message}`).join("; ");
    throw new Error(`Invalid environment configuration: ${issues}`);
  }
  if (parsed.data.NODE_ENV === "production" && parsed.data.BETTER_AUTH_SECRET.startsWith("dev-only")) {
    throw new Error("BETTER_AUTH_SECRET must be set in production");
  }
  cached = parsed.data;
  return cached;
}

/** Test helper: forget the memoized environment. */
export function resetEnvCache(): void {
  cached = undefined;
}

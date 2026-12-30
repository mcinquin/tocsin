import type { Env } from "@/lib/env";

/** LDAP settings derived from the environment. */
export interface LdapConfig {
  url: string;
  bindDn?: string;
  bindPassword?: string;
  userBaseDn: string;
  userFilter: string;
  groupBaseDn?: string;
  groupFilter: string;
  useMemberOf: boolean;
  tlsRejectUnauthorized: boolean;
  /** PEM file of an extra trusted CA (ldaps:// only). */
  tlsCaFile?: string;
  sessionHours: number;
  /** Per-operation timeout (ms). */
  timeoutMs: number;
  /** TCP + TLS handshake timeout (ms). */
  connectTimeoutMs: number;
}

/** A search result entry with every attribute normalized to a list of strings (binary → hex). */
export interface LdapEntry {
  dn: string;
  attributes: Record<string, string[]>;
}

export interface LdapSearchOptions {
  filter: string;
  scope: "base" | "one" | "sub";
  attributes: string[];
  sizeLimit?: number;
}

/** Minimal LDAP connection used by tocsin (abstracted so tests can mock the directory). */
export interface LdapConnection {
  bind(dn: string, password: string): Promise<void>;
  search(baseDn: string, options: LdapSearchOptions): Promise<LdapEntry[]>;
  close(): Promise<void>;
}

/** Opens a connection for a configuration. */
export type LdapConnector = (config: LdapConfig) => LdapConnection;

/** Identity resolved from the directory after a successful user bind. */
export interface LdapIdentity {
  dn: string;
  /** Stable identifier (entryUUID / objectGUID, else the lower-cased DN). */
  externalId: string;
  username: string;
  email: string;
  name: string;
  /** Group DNs and/or names the user belongs to. */
  groups: string[];
}

/** The directory could not be reached or the service bind failed (not a credential problem). */
export class LdapUnavailableError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "LdapUnavailableError";
  }
}

/** The search matched more entries than `sizeLimit` (treated as an ambiguous match). */
export class LdapSizeLimitError extends Error {
  constructor(options?: ErrorOptions) {
    super("LDAP size limit exceeded", options);
    this.name = "LdapSizeLimitError";
  }
}

const USER_ATTRIBUTES = ["mail", "displayName", "cn", "uid", "sAMAccountName", "memberOf", "entryUUID", "objectGUID"];

/** LDAP configuration from the environment, or null when LDAP is not configured. */
export function getLdapConfig(env: Env): LdapConfig | null {
  if (!env.LDAP_URL || !env.LDAP_USER_BASE_DN) return null;
  return {
    url: env.LDAP_URL,
    ...(env.LDAP_BIND_DN ? { bindDn: env.LDAP_BIND_DN } : {}),
    ...(env.LDAP_BIND_PASSWORD ? { bindPassword: env.LDAP_BIND_PASSWORD } : {}),
    userBaseDn: env.LDAP_USER_BASE_DN,
    userFilter: env.LDAP_USER_FILTER,
    ...(env.LDAP_GROUP_BASE_DN ? { groupBaseDn: env.LDAP_GROUP_BASE_DN } : {}),
    groupFilter: env.LDAP_GROUP_FILTER,
    useMemberOf: env.LDAP_USE_MEMBER_OF,
    tlsRejectUnauthorized: env.LDAP_TLS_REJECT_UNAUTHORIZED === "true",
    ...(env.LDAP_TLS_CA_FILE ? { tlsCaFile: env.LDAP_TLS_CA_FILE } : {}),
    sessionHours: env.LDAP_SESSION_HOURS,
    timeoutMs: env.LDAP_TIMEOUT_SECONDS * 1000,
    connectTimeoutMs: Math.min(5_000, env.LDAP_TIMEOUT_SECONDS * 1000),
  };
}

/**
 * Escape a value for use inside an LDAP search filter (RFC 4515 §3): `\`, `*`, `(`, `)` and NUL
 * are replaced by their `\xx` hex form. Non-ASCII characters are left as UTF-8, which RFC 4515 allows.
 */
export function escapeLdapFilterValue(value: string): string {
  return value.replace(/[\\*()\0]/g, (char) => `\\${char.charCodeAt(0).toString(16).padStart(2, "0")}`);
}

/** Replace `{{name}}` placeholders in a filter template with RFC 4515-escaped values. */
export function renderLdapFilter(template: string, values: Record<string, string>): string {
  return template.replace(/\{\{(\w+)\}\}/g, (match, key: string) => {
    const value = values[key];
    return value === undefined ? match : escapeLdapFilterValue(value);
  });
}

function first(entry: LdapEntry, ...names: string[]): string | undefined {
  for (const name of names) {
    const key = Object.keys(entry.attributes).find((k) => k.toLowerCase() === name.toLowerCase());
    const value = key ? entry.attributes[key]?.find((v) => v.trim() !== "") : undefined;
    if (value) return value.trim();
  }
  return undefined;
}

function all(entry: LdapEntry, name: string): string[] {
  const key = Object.keys(entry.attributes).find((k) => k.toLowerCase() === name.toLowerCase());
  return key ? (entry.attributes[key] ?? []).filter((v) => v.trim() !== "") : [];
}

async function closeQuietly(connection: LdapConnection): Promise<void> {
  try {
    await connection.close();
  } catch {
    // ignore: the connection is discarded anyway
  }
}

/** Fallback e-mail for directory entries without `mail` (`.invalid` is a reserved TLD). */
function fallbackEmail(username: string): string {
  const local =
    username
      .toLowerCase()
      .replace(/[^a-z0-9._-]/g, "_")
      .slice(0, 64) || "user";
  return `${local}@ldap.invalid`;
}

/**
 * Authenticate a user against the directory:
 * 1. service bind (LDAP_BIND_DN), 2. user search with an escaped filter (exactly one match),
 * 3. bind as the found DN with the given password on a separate connection,
 * 4. read groups (`memberOf` or a group search).
 * Returns null for any credential problem (unknown user, ambiguous match, wrong or empty password)
 * so callers cannot distinguish them. Throws `LdapUnavailableError` when the directory is unreachable.
 */
export async function authenticateLdapUser(
  config: LdapConfig,
  connect: LdapConnector,
  rawUsername: string,
  password: string,
): Promise<LdapIdentity | null> {
  const username = rawUsername.trim();
  // An empty password would turn the user bind into an anonymous (unauthenticated) bind that succeeds.
  if (!username || username.length > 256 || username.includes("\0") || password.length === 0) return null;

  const service = connect(config);
  try {
    try {
      if (config.bindDn) await service.bind(config.bindDn, config.bindPassword ?? "");
    } catch (error) {
      throw new LdapUnavailableError("LDAP service bind failed", { cause: error });
    }

    let entries: LdapEntry[];
    try {
      entries = await service.search(config.userBaseDn, {
        filter: renderLdapFilter(config.userFilter, { username }),
        scope: "sub",
        attributes: USER_ATTRIBUTES,
        sizeLimit: 2,
      });
    } catch (error) {
      if (error instanceof LdapSizeLimitError) return null;
      throw new LdapUnavailableError("LDAP user search failed", { cause: error });
    }
    if (entries.length !== 1) return null;
    const entry = entries[0];
    if (!entry?.dn) return null;

    const userConnection = connect(config);
    try {
      await userConnection.bind(entry.dn, password);
    } catch {
      return null;
    } finally {
      await closeQuietly(userConnection);
    }

    let groups: string[] = [];
    if (config.useMemberOf) {
      groups = all(entry, "memberOf");
    } else if (config.groupBaseDn) {
      try {
        const groupEntries = await service.search(config.groupBaseDn, {
          filter: renderLdapFilter(config.groupFilter, { dn: entry.dn, username }),
          scope: "sub",
          attributes: ["cn"],
          sizeLimit: 1000,
        });
        groups = groupEntries.flatMap((group) => [group.dn, ...all(group, "cn")]);
      } catch (error) {
        throw new LdapUnavailableError("LDAP group search failed", { cause: error });
      }
    }

    return {
      dn: entry.dn,
      externalId: first(entry, "entryUUID", "objectGUID") ?? entry.dn.toLowerCase(),
      username,
      email: (first(entry, "mail") ?? fallbackEmail(username)).toLowerCase(),
      name: first(entry, "displayName", "cn") ?? username,
      groups: [...new Set(groups)],
    };
  } finally {
    await closeQuietly(service);
  }
}

/** Outcome of a successful diagnostic: service bind only, or the result of the user lookup. */
type LdapTestOutcome = "bound" | "userNotFound" | "userAmbiguous" | "userFound";

export type LdapTestResult =
  | { ok: true; outcome: LdapTestOutcome; user?: { dn: string; email: string; groups: string[] } | null }
  /** `error` is the LDAP library's message, or null when none is available. */
  | { ok: false; error: string | null };

/**
 * Admin diagnostic: service bind + a base search, optionally looking a user up (no password check)
 * to show the DN and groups that would be used.
 */
export async function testLdapConnection(
  config: LdapConfig,
  connect: LdapConnector,
  username?: string,
): Promise<LdapTestResult> {
  const connection = connect(config);
  try {
    if (config.bindDn) await connection.bind(config.bindDn, config.bindPassword ?? "");
    await connection.search(config.userBaseDn, { filter: "(objectClass=*)", scope: "base", attributes: ["1.1"] });
    const trimmed = username?.trim();
    if (!trimmed) return { ok: true, outcome: "bound" };

    const entries = await connection.search(config.userBaseDn, {
      filter: renderLdapFilter(config.userFilter, { username: trimmed }),
      scope: "sub",
      attributes: USER_ATTRIBUTES,
      sizeLimit: 2,
    });
    if (entries.length !== 1 || !entries[0]) {
      return { ok: true, outcome: entries.length === 0 ? "userNotFound" : "userAmbiguous", user: null };
    }
    const entry = entries[0];
    let groups = all(entry, "memberOf");
    if (!config.useMemberOf && config.groupBaseDn) {
      const groupEntries = await connection.search(config.groupBaseDn, {
        filter: renderLdapFilter(config.groupFilter, { dn: entry.dn, username: trimmed }),
        scope: "sub",
        attributes: ["cn"],
        sizeLimit: 1000,
      });
      groups = groupEntries.flatMap((group) => [group.dn, ...all(group, "cn")]);
    }
    return {
      ok: true,
      outcome: "userFound",
      user: { dn: entry.dn, email: first(entry, "mail") ?? "", groups: [...new Set(groups)] },
    };
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : null };
  } finally {
    await closeQuietly(connection);
  }
}

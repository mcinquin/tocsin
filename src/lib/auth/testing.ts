import { getEnv, type Env } from "@/lib/env";
import { createTestDb } from "@/lib/test/pglite";
import { createAuth } from "./config";
import type { LdapConnection, LdapConnector, LdapEntry, LdapSearchOptions } from "./ldap";

/**
 * Test helpers (Vitest only): Better Auth on PGlite and an in-memory LDAP directory.
 */

export const TEST_LDAP = {
  url: "ldap://directory.test",
  serviceDn: "cn=service,dc=example,dc=org",
  servicePassword: "service-secret",
  userBaseDn: "ou=people,dc=example,dc=org",
  groupBaseDn: "ou=groups,dc=example,dc=org",
} as const;

/** Environment with LDAP pointed at the mock directory. */
export function testEnv(overrides: Partial<Env> = {}): Env {
  return {
    ...getEnv(),
    LDAP_URL: TEST_LDAP.url,
    LDAP_BIND_DN: TEST_LDAP.serviceDn,
    LDAP_BIND_PASSWORD: TEST_LDAP.servicePassword,
    LDAP_USER_BASE_DN: TEST_LDAP.userBaseDn,
    LDAP_USER_FILTER: "(&(objectClass=person)(uid={{username}}))",
    LDAP_GROUP_BASE_DN: TEST_LDAP.groupBaseDn,
    LDAP_GROUP_FILTER: "(member={{dn}})",
    LDAP_USE_MEMBER_OF: false,
    LDAP_SESSION_HOURS: 8,
    ...overrides,
  };
}

export interface MockLdapUser {
  uid: string;
  password: string;
  mail?: string;
  displayName?: string;
  memberOf?: string[];
}

export interface MockLdapGroup {
  dn: string;
  cn: string;
  members: string[];
}

function unescapeFilterValue(value: string): string {
  return value.replace(/\\([0-9a-f]{2})/gi, (_, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)));
}

function filterValue(filter: string, attribute: string): string | null {
  const match = new RegExp(`\\(${attribute}=((?:\\\\[0-9a-fA-F]{2}|[^)\\\\])*)\\)`).exec(filter);
  return match?.[1] === undefined ? null : unescapeFilterValue(match[1]);
}

/** In-memory directory. Like real servers, a bind with an empty password succeeds (anonymous bind). */
export function createMockDirectory(initial: { users: MockLdapUser[]; groups?: MockLdapGroup[] }) {
  const state = { users: [...initial.users], groups: [...(initial.groups ?? [])], unavailable: false };
  const log = { binds: [] as string[], filters: [] as string[] };
  const userDn = (uid: string) => `uid=${uid},${TEST_LDAP.userBaseDn}`;

  const toEntry = (u: MockLdapUser): LdapEntry => ({
    dn: userDn(u.uid),
    attributes: {
      uid: [u.uid],
      ...(u.mail ? { mail: [u.mail] } : {}),
      ...(u.displayName ? { displayName: [u.displayName] } : {}),
      ...(u.memberOf ? { memberOf: u.memberOf } : {}),
      entryUUID: [`uuid-${u.uid}`],
    },
  });

  const connector: LdapConnector = (): LdapConnection => ({
    async bind(dn, password) {
      if (state.unavailable) throw new Error("connect ECONNREFUSED");
      log.binds.push(dn);
      if (password === "") return; // RFC 4513 unauthenticated bind: succeeds without checking anything
      if (dn === TEST_LDAP.serviceDn && password === TEST_LDAP.servicePassword) return;
      const found = state.users.find((u) => userDn(u.uid) === dn);
      if (!found || found.password !== password) throw new Error("Invalid credentials");
    },
    async search(baseDn: string, options: LdapSearchOptions) {
      if (state.unavailable) throw new Error("connect ECONNREFUSED");
      log.filters.push(options.filter);
      if (options.scope === "base") return [{ dn: baseDn, attributes: {} }];
      if (baseDn === TEST_LDAP.userBaseDn) {
        const uid = filterValue(options.filter, "uid");
        return state.users.filter((u) => u.uid === uid).map(toEntry);
      }
      if (baseDn === TEST_LDAP.groupBaseDn) {
        const dn = filterValue(options.filter, "member");
        return state.groups
          .filter((g) => dn !== null && g.members.includes(dn))
          .map((g) => ({ dn: g.dn, attributes: { cn: [g.cn] } }));
      }
      return [];
    },
    async close() {},
  });

  return { connector, state, log, userDn };
}

/** Better Auth instance backed by a fresh PGlite database. */
export async function createTestAuth(options: { env?: Env; ldapConnector?: LdapConnector } = {}) {
  const { db, close } = await createTestDb();
  const auth = createAuth({
    db,
    env: options.env ?? testEnv(),
    ...(options.ldapConnector ? { ldapConnector: options.ldapConnector } : {}),
  });
  return { auth, db, close };
}

/** `Cookie` header value from the `Set-Cookie` headers of a response. */
export function cookieHeaderFrom(headers: Headers): string {
  return headers
    .getSetCookie()
    .map((cookie) => cookie.split(";")[0])
    .join("; ");
}

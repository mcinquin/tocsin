import { betterAuth } from "better-auth";
import { drizzleAdapter } from "better-auth/adapters/drizzle";
import { nextCookies } from "better-auth/next-js";
import { admin, organization } from "better-auth/plugins";
import { getDb, type Database } from "@/lib/db/client";
import * as schema from "@/lib/db/schema";
import { getEnv, type Env } from "@/lib/env";
import { clientIpOptions } from "./client-ip";
import { getLdapConfig, type LdapConnector } from "./ldap";
import { ldaptsConnector } from "./ldap-client";
import { ldapPlugin } from "./ldap-plugin";

/**
 * Organization / admin plugin HTTP routes that are disabled: team and user administration goes
 * through server actions that enforce tocsin's role model (incl. `viewer`) and write the audit log.
 * The same endpoints stay callable server-side through `auth.api.*`.
 */
const DISABLED_PLUGIN_PATHS = [
  "/organization/accept-invitation",
  "/organization/add-team-member",
  "/organization/cancel-invitation",
  "/organization/check-slug",
  "/organization/create",
  "/organization/create-role",
  "/organization/create-team",
  "/organization/delete",
  "/organization/delete-role",
  "/organization/get-active-member",
  "/organization/get-active-member-role",
  "/organization/get-full-organization",
  "/organization/get-invitation",
  "/organization/get-organization",
  "/organization/get-role",
  "/organization/invite-member",
  "/organization/leave",
  "/organization/list",
  "/organization/list-invitations",
  "/organization/list-members",
  "/organization/list-roles",
  "/organization/list-team-members",
  "/organization/list-teams",
  "/organization/list-user-invitations",
  "/organization/list-user-teams",
  "/organization/reject-invitation",
  "/organization/remove-member",
  "/organization/remove-team",
  "/organization/remove-team-member",
  "/organization/set-active",
  "/organization/set-active-team",
  "/organization/update",
  "/organization/update-member-role",
  "/organization/update-role",
  "/organization/update-team",
  "/admin/ban-user",
  "/admin/create-user",
  "/admin/get-user",
  "/admin/has-permission",
  "/admin/impersonate-user",
  "/admin/list-users",
  "/admin/list-user-sessions",
  "/admin/remove-user",
  "/admin/revoke-user-session",
  "/admin/revoke-user-sessions",
  "/admin/set-role",
  "/admin/set-user-password",
  "/admin/stop-impersonating",
  "/admin/unban-user",
  "/admin/update-user",
];

export interface CreateAuthOptions {
  /** Database to use (defaults to the shared pool); tests inject a PGlite database. */
  db?: Database;
  /** Environment (defaults to `getEnv()`). */
  env?: Env;
  /** LDAP connector (defaults to ldapts); tests inject a mock directory. */
  ldapConnector?: LdapConnector;
}

/**
 * Better Auth configuration.
 * - local accounts (email + password), no public sign-up: accounts come from invitations
 *   (`invitations.ts`), the bootstrap admin (`bootstrap.ts`) or LDAP (`ldap-plugin.ts`)
 * - admin plugin: global roles (admin | user), bans, session revocation
 * - organization plugin: teams are Better Auth organizations (owner | admin | member | viewer)
 */
export function createAuth(options: CreateAuthOptions = {}) {
  const env = options.env ?? getEnv();
  const db = options.db ?? getDb();
  return betterAuth({
    secret: env.BETTER_AUTH_SECRET,
    baseURL: env.BETTER_AUTH_URL,
    database: drizzleAdapter(db, { provider: "pg", schema, usePlural: false }),
    emailAndPassword: { enabled: true, disableSignUp: true, minPasswordLength: 12, maxPasswordLength: 256 },
    session: { expiresIn: 60 * 60 * 24 * 7, updateAge: 60 * 60 * 24 },
    // Client IP for rate limiting and sessions: see clientIpOptions() and docs/deployment.md.
    advanced: { ipAddress: clientIpOptions(env) },
    rateLimit: {
      enabled: true,
      storage: "database",
      customRules: {
        "/sign-in/email": { window: 60, max: 5 },
        "/change-password": { window: 60, max: 5 },
      },
    },
    disabledPaths: DISABLED_PLUGIN_PATHS,
    plugins: [
      admin(),
      organization({
        allowUserToCreateOrganization: true,
        schema: {
          member: {
            additionalFields: {
              source: { type: "string", required: false, defaultValue: "manual", input: false },
            },
          },
        },
      }),
      ldapPlugin({ db, getConfig: () => getLdapConfig(env), connect: options.ldapConnector ?? ldaptsConnector }),
      nextCookies(),
    ],
  });
}

export type Auth = ReturnType<typeof createAuth>;

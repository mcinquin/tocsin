import { and, eq } from "drizzle-orm";
import type { BetterAuthPlugin } from "better-auth";
import { APIError, createAuthEndpoint } from "better-auth/api";
import { setSessionCookie } from "better-auth/cookies";
import { z } from "zod";
import type { Database } from "@/lib/db/client";
import { account, user } from "@/lib/db/schema";
import { writeAudit } from "./audit";
import { authenticateLdapUser, LdapUnavailableError, type LdapConfig, type LdapConnector } from "./ldap";
import { loadGroupMappings, resolveMappedTeams, syncLdapMemberships } from "./ldap-sync";
import { findUserIdByEmail, insertUserWithPersonalTeam, renamePersonalTeam } from "./provisioning";

export interface LdapPluginOptions {
  db: Database;
  /** Current LDAP configuration; null disables the endpoint (404). */
  getConfig: () => LdapConfig | null;
  connect: LdapConnector;
}

/** Single generic message for every credential/authorization failure (no user enumeration). */
export const LDAP_INVALID_CREDENTIALS = "Invalid credentials or access not allowed.";

const signInLdapBody = z.object({
  username: z.string().min(1).max(256),
  password: z.string().min(1).max(1024),
});

function invalidCredentials(): APIError {
  return new APIError("UNAUTHORIZED", { message: LDAP_INVALID_CREDENTIALS, code: "INVALID_CREDENTIALS" });
}

async function findLdapUserId(db: Database, externalId: string): Promise<string | null> {
  const [row] = await db
    .select({ userId: account.userId })
    .from(account)
    .where(and(eq(account.providerId, "ldap"), eq(account.accountId, externalId)))
    .limit(1);
  return row?.userId ?? null;
}

/**
 * Better Auth plugin adding `POST /api/auth/sign-in/ldap` (`auth.api.signInLdap`).
 * Authenticates against the directory, provisions the user on first login (personal team,
 * `ldap` account), syncs LDAP-sourced team memberships from `ldap_group_mappings`, then opens a
 * non-refreshing session lasting `LDAP_SESSION_HOURS`. Rate-limited like the other sign-in paths.
 */
export function ldapPlugin(options: LdapPluginOptions) {
  return {
    id: "tocsin-ldap",
    rateLimit: [{ pathMatcher: (path: string) => path === "/sign-in/ldap", window: 60, max: 5 }],
    endpoints: {
      signInLdap: createAuthEndpoint(
        "/sign-in/ldap",
        {
          method: "POST",
          body: signInLdapBody,
          metadata: {
            openapi: {
              summary: "Sign in with LDAP",
              description: "Authenticate against the configured LDAP directory",
            },
          },
        },
        async (ctx) => {
          const config = options.getConfig();
          if (!config) throw new APIError("NOT_FOUND", { message: "LDAP is not configured." });
          const { db } = options;

          let identity;
          try {
            identity = await authenticateLdapUser(config, options.connect, ctx.body.username, ctx.body.password);
          } catch (error) {
            if (error instanceof LdapUnavailableError) {
              ctx.context.logger.error("LDAP directory unavailable", error.cause ?? error);
              throw new APIError("SERVICE_UNAVAILABLE", { message: "LDAP directory unavailable. Try again later." });
            }
            throw error;
          }
          if (!identity) {
            ctx.context.logger.warn("LDAP sign-in failed (bad credentials or unknown user)");
            throw invalidCredentials();
          }

          const desired = resolveMappedTeams(identity.groups, await loadGroupMappings(db));
          let userId = await findLdapUserId(db, identity.externalId);

          if (desired.size === 0) {
            // Access revoked in the directory: drop LDAP-sourced memberships, keep manual ones.
            if (userId) {
              const existingUserId = userId;
              await db.transaction(async (tx) => {
                await syncLdapMemberships(tx, existingUserId, desired);
                await writeAudit(tx, {
                  actorUserId: existingUserId,
                  action: "auth.ldap.sign_in_refused",
                  targetType: "user",
                  targetId: existingUserId,
                  meta: { reason: "no_mapped_group" },
                });
              });
            }
            ctx.context.logger.warn("LDAP sign-in refused: no mapped group");
            throw invalidCredentials();
          }

          if (!userId) {
            if (await findUserIdByEmail(db, identity.email)) {
              // Never attach a directory identity to an existing (e.g. local) account: that would let
              // whoever controls the directory `mail` attribute take that account over.
              ctx.context.logger.warn("LDAP sign-in refused: e-mail already used by another account");
              throw invalidCredentials();
            }
            const created = await db.transaction(async (tx) => {
              const result = await insertUserWithPersonalTeam(tx, {
                email: identity.email,
                name: identity.name,
                role: "user",
                emailVerified: true,
                account: { providerId: "ldap", accountId: identity.externalId },
              });
              await writeAudit(tx, {
                actorUserId: result.userId,
                action: "auth.ldap.user_created",
                targetType: "user",
                targetId: result.userId,
                meta: { dn: identity.dn },
              });
              return result.userId;
            });
            userId = created;
          }

          const finalUserId = userId;
          const sync = await db.transaction(async (tx) => {
            const result = await syncLdapMemberships(tx, finalUserId, desired);
            await tx.update(user).set({ name: identity.name, updatedAt: new Date() }).where(eq(user.id, finalUserId));
            await renamePersonalTeam(tx, finalUserId, identity.name);
            await writeAudit(tx, {
              actorUserId: finalUserId,
              action: "auth.ldap.sign_in",
              targetType: "user",
              targetId: finalUserId,
              meta: { ...result },
            });
            return result;
          });
          ctx.context.logger.info("LDAP sign-in", { userId: finalUserId, ...sync });

          const authUser = await ctx.context.internalAdapter.findUserById(finalUserId);
          if (!authUser) throw invalidCredentials();
          // dontRememberMe=true: browser-session cookie and no sliding refresh, so the session ends after
          // exactly LDAP_SESSION_HOURS. Banned users are rejected by the admin plugin's session hook.
          const session = await ctx.context.internalAdapter.createSession(
            authUser.id,
            true,
            { expiresAt: new Date(Date.now() + config.sessionHours * 3600 * 1000) },
            true,
          );
          await setSessionCookie(ctx, { session, user: authUser }, true);
          return ctx.json({
            redirect: false,
            token: session.token,
            user: { id: authUser.id, name: authUser.name, email: authUser.email },
          });
        },
      ),
    },
  } satisfies BetterAuthPlugin;
}

import { hashPassword } from "better-auth/crypto";
import { like, or, eq } from "drizzle-orm";
import { z } from "zod";
import type { Database } from "@/lib/db/client";
import { user } from "@/lib/db/schema";
import type { Env } from "@/lib/env";
import { writeAudit } from "./audit";
import { BOOTSTRAP_ADMIN_NAME } from "@/i18n/names";
import { findUserIdByEmail, insertUserWithPersonalTeam, normalizeEmail } from "./provisioning";

export type BootstrapResult =
  | { status: "created"; userId: string; email: string }
  | { status: "skipped"; reason: "admin_exists" | "not_configured" | "email_taken" };

const credentialsSchema = z.object({
  email: z.email(),
  password: z.string().min(12, "ADMIN_PASSWORD must be at least 12 characters").max(256),
});

/**
 * Create the first global admin from `ADMIN_EMAIL` / `ADMIN_PASSWORD` when no admin exists yet.
 * Idempotent: does nothing when an admin already exists or the variables are unset. Safe to call
 * at every worker start (no Next.js dependency). The password is hashed with Better Auth's default
 * hasher (scrypt) so the admin can sign in with the email/password form.
 */
export async function ensureBootstrapAdmin(
  db: Database,
  env: Pick<Env, "ADMIN_EMAIL" | "ADMIN_PASSWORD">,
  hash: (password: string) => Promise<string> = hashPassword,
): Promise<BootstrapResult> {
  if (!env.ADMIN_EMAIL || !env.ADMIN_PASSWORD) return { status: "skipped", reason: "not_configured" };
  const credentials = credentialsSchema.parse({ email: normalizeEmail(env.ADMIN_EMAIL), password: env.ADMIN_PASSWORD });

  const [existingAdmin] = await db
    .select({ id: user.id })
    .from(user)
    .where(
      or(eq(user.role, "admin"), like(user.role, "admin,%"), like(user.role, "%,admin"), like(user.role, "%,admin,%")),
    )
    .limit(1);
  if (existingAdmin) return { status: "skipped", reason: "admin_exists" };

  const passwordHash = await hash(credentials.password);
  return db.transaction(async (tx) => {
    // Re-check inside the transaction: the worker and the CLI script may race.
    if (await findUserIdByEmail(tx, credentials.email)) return { status: "skipped", reason: "email_taken" } as const;
    const { userId } = await insertUserWithPersonalTeam(tx, {
      email: credentials.email,
      name: BOOTSTRAP_ADMIN_NAME,
      role: "admin",
      emailVerified: true,
      account: { providerId: "credential", passwordHash },
    });
    await writeAudit(tx, {
      actorUserId: null,
      action: "admin.bootstrap",
      targetType: "user",
      targetId: userId,
      meta: { email: credentials.email },
    });
    return { status: "created", userId, email: credentials.email } as const;
  });
}

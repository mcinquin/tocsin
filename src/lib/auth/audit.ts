import { auditLog } from "@/lib/db/schema";
import type { DbExecutor } from "./db-types";

/** Sensitive actions recorded in `audit_log`. */
export type AuditAction =
  | "admin.bootstrap"
  | "auth.ldap.sign_in"
  | "auth.ldap.user_created"
  | "auth.ldap.sign_in_refused"
  | "invitation.create"
  | "invitation.revoke"
  | "invitation.accept"
  | "user.role.set"
  | "user.ban"
  | "user.unban"
  | "user.sessions.revoke"
  | "team.create"
  | "team.member.add"
  | "team.member.role"
  | "team.member.remove"
  | "ldap.mapping.create"
  | "ldap.mapping.update"
  | "ldap.mapping.delete"
  | "ldap.test"
  | "account.password.change"
  | "account.session.revoke"
  | "project.create"
  | "project.archive"
  | "project.unarchive"
  | "project.delete"
  | "component.delete"
  | "triage.update"
  | "sync.rerun";

export interface AuditEntry {
  actorUserId: string | null;
  action: AuditAction;
  targetType?: string;
  targetId?: string;
  meta?: Record<string, unknown>;
}

/** Append an entry to the audit log. Never pass secrets (passwords, tokens) in `meta`. */
export async function writeAudit(db: DbExecutor, entry: AuditEntry): Promise<void> {
  await db.insert(auditLog).values({
    actorUserId: entry.actorUserId,
    action: entry.action,
    targetType: entry.targetType ?? null,
    targetId: entry.targetId ?? null,
    meta: entry.meta ?? {},
  });
}

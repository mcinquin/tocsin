import { sql } from "drizzle-orm";
import {
  boolean,
  index,
  jsonb,
  pgTable,
  primaryKey,
  serial,
  integer,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from "drizzle-orm/pg-core";
import { organization, user } from "./auth";
import { vulnerabilities } from "./vulns";

const tz = (name: string) => timestamp(name, { withTimezone: true, mode: "date" });
const vulnFk = { onDelete: "cascade", onUpdate: "cascade" } as const;

export type ComponentKind = "package" | "os" | "product";
export type TriageStatus = "open" | "in_progress" | "fixed" | "accepted" | "not_applicable";
export type TeamRole = "owner" | "admin" | "member" | "viewer";

/** Invitation to create a LOCAL account (app-level; distinct from Better Auth org invitations). */
export const accountInvitations = pgTable(
  "account_invitations",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    email: text("email").notNull(),
    /** SHA-256 of the random token sent in the link; the clear token is never stored. */
    tokenHash: text("token_hash").notNull(),
    organizationId: text("organization_id").references(() => organization.id, { onDelete: "cascade" }),
    role: text("role").$type<TeamRole>().notNull().default("member"),
    invitedBy: text("invited_by").references(() => user.id, { onDelete: "set null" }),
    expiresAt: tz("expires_at").notNull(),
    usedAt: tz("used_at"),
    revokedAt: tz("revoked_at"),
    createdAt: tz("created_at").notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex("account_invitations_token_idx").on(t.tokenHash),
    index("account_invitations_email_idx").on(t.email),
  ],
);

/** LDAP group → team mapping, applied at every LDAP sign-in. */
export const ldapGroupMappings = pgTable(
  "ldap_group_mappings",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    /** Group DN or cn, compared case-insensitively. */
    group: text("group").notNull(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organization.id, { onDelete: "cascade" }),
    role: text("role").$type<TeamRole>().notNull().default("member"),
    createdAt: tz("created_at").notNull().defaultNow(),
  },
  (t) => [uniqueIndex("ldap_group_mappings_unique").on(t.group, t.organizationId)],
);

export const projects = pgTable(
  "projects",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organization.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    description: text("description"),
    createdBy: text("created_by").references(() => user.id, { onDelete: "set null" }),
    createdAt: tz("created_at").notNull().defaultNow(),
    updatedAt: tz("updated_at").notNull().defaultNow(),
    archivedAt: tz("archived_at"),
  },
  (t) => [
    index("projects_org_idx").on(t.organizationId),
    uniqueIndex("projects_org_name_idx").on(t.organizationId, t.name),
  ],
);

/**
 * A component used by a project, matched on its identity only (no version comparison):
 * - package: ecosystem (npm, PyPI, Maven…) + name → every GHSA / OSV advisory of that package;
 * - os:      distro release in OSV naming (Debian:12, Alpine:v3.20…) in `ecosystem` → every OSV advisory of that release;
 * - product: vendor + product (CPE naming) → every NVD CPE / CVE List V5 record of that product.
 */
export const components = pgTable(
  "components",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    kind: text("kind").$type<ComponentKind>().notNull(),
    ecosystem: text("ecosystem"),
    name: text("name"),
    vendor: text("vendor"),
    product: text("product"),
    notes: text("notes"),
    createdBy: text("created_by").references(() => user.id, { onDelete: "set null" }),
    createdAt: tz("created_at").notNull().defaultNow(),
    updatedAt: tz("updated_at").notNull().defaultNow(),
    lastMatchedAt: tz("last_matched_at"),
  },
  (t) => [
    index("components_project_idx").on(t.projectId),
    index("components_pkg_idx").on(t.ecosystem, t.name),
    index("components_product_idx").on(t.vendor, t.product),
    uniqueIndex("components_identity_idx").on(
      t.projectId,
      t.kind,
      sql`coalesce(${t.ecosystem}, '')`,
      sql`coalesce(${t.name}, '')`,
      sql`coalesce(${t.vendor}, '')`,
      sql`coalesce(${t.product}, '')`,
    ),
  ],
);

/** A vulnerability concerning a component. Recomputed by the matching engine, never edited by users. */
export const componentMatches = pgTable(
  "component_matches",
  {
    componentId: uuid("component_id")
      .notNull()
      .references(() => components.id, { onDelete: "cascade" }),
    vulnId: text("vuln_id")
      .notNull()
      .references(() => vulnerabilities.id, vulnFk),
    /** `os` components only: every advisory row of the release announces a fixed version. */
    distroFixed: boolean("distro_fixed").notNull().default(false),
    firstMatchedAt: tz("first_matched_at").notNull().defaultNow(),
  },
  (t) => [primaryKey({ columns: [t.componentId, t.vulnId] }), index("component_matches_vuln_idx").on(t.vulnId)],
);

/** Triage decision of a team for a vulnerability in a project. */
export const triage = pgTable(
  "triage",
  {
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    vulnId: text("vuln_id")
      .notNull()
      .references(() => vulnerabilities.id, vulnFk),
    status: text("status").$type<TriageStatus>().notNull().default("open"),
    note: text("note"),
    updatedBy: text("updated_by").references(() => user.id, { onDelete: "set null" }),
    updatedAt: tz("updated_at").notNull().defaultNow(),
  },
  (t) => [primaryKey({ columns: [t.projectId, t.vulnId] })],
);

export const triageHistory = pgTable(
  "triage_history",
  {
    id: serial("id").primaryKey(),
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    vulnId: text("vuln_id")
      .notNull()
      .references(() => vulnerabilities.id, vulnFk),
    fromStatus: text("from_status").$type<TriageStatus>(),
    toStatus: text("to_status").$type<TriageStatus>().notNull(),
    note: text("note"),
    changedBy: text("changed_by").references(() => user.id, { onDelete: "set null" }),
    changedAt: tz("changed_at").notNull().defaultNow(),
  },
  (t) => [index("triage_history_idx").on(t.projectId, t.vulnId)],
);

export type NotificationKind = "new_match" | "kev_added" | "malware" | "priority_raised";

/** In-app inbox. Unique per (user, kind, component, vuln) so re-matching never duplicates. */
export const notifications = pgTable(
  "notifications",
  {
    id: serial("id").primaryKey(),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    kind: text("kind").$type<NotificationKind>().notNull(),
    projectId: uuid("project_id").references(() => projects.id, { onDelete: "cascade" }),
    componentId: uuid("component_id").references(() => components.id, { onDelete: "cascade" }),
    vulnId: text("vuln_id")
      .notNull()
      .references(() => vulnerabilities.id, vulnFk),
    createdAt: tz("created_at").notNull().defaultNow(),
    readAt: tz("read_at"),
    emailedAt: tz("emailed_at"),
  },
  (t) => [
    uniqueIndex("notifications_unique").on(t.userId, t.kind, sql`coalesce(${t.componentId}::text, '')`, t.vulnId),
    index("notifications_user_idx").on(t.userId, t.createdAt),
  ],
);

export type NotificationThreshold = "all" | "high" | "priority";

export const notificationPreferences = pgTable("notification_preferences", {
  userId: text("user_id")
    .primaryKey()
    .references(() => user.id, { onDelete: "cascade" }),
  inAppThreshold: text("in_app_threshold").$type<NotificationThreshold>().notNull().default("all"),
  emailEnabled: boolean("email_enabled").notNull().default(false),
  emailMode: text("email_mode").$type<"immediate" | "daily">().notNull().default("daily"),
  emailThreshold: text("email_threshold").$type<NotificationThreshold>().notNull().default("priority"),
  updatedAt: tz("updated_at").notNull().defaultNow(),
});

/** Projects a user muted (no notifications), still visible. */
export const projectMutes = pgTable(
  "project_mutes",
  {
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
  },
  (t) => [primaryKey({ columns: [t.userId, t.projectId] })],
);

/** Transactional outbox for e-mails (worker sends, retries with backoff). */
export const emailOutbox = pgTable(
  "email_outbox",
  {
    id: serial("id").primaryKey(),
    dedupeKey: text("dedupe_key").notNull(),
    userId: text("user_id").references(() => user.id, { onDelete: "cascade" }),
    to: text("to").notNull(),
    subject: text("subject").notNull(),
    text: text("text").notNull(),
    html: text("html"),
    status: text("status").$type<"pending" | "sent" | "failed">().notNull().default("pending"),
    attempts: integer("attempts").notNull().default(0),
    nextAttemptAt: tz("next_attempt_at").notNull().defaultNow(),
    sentAt: tz("sent_at"),
    lastError: text("last_error"),
    createdAt: tz("created_at").notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex("email_outbox_dedupe_idx").on(t.dedupeKey),
    index("email_outbox_pending_idx").on(t.status, t.nextAttemptAt),
  ],
);

export const auditLog = pgTable(
  "audit_log",
  {
    id: serial("id").primaryKey(),
    actorUserId: text("actor_user_id").references(() => user.id, { onDelete: "set null" }),
    action: text("action").notNull(),
    targetType: text("target_type"),
    targetId: text("target_id"),
    meta: jsonb("meta")
      .$type<Record<string, unknown>>()
      .notNull()
      .default(sql`'{}'::jsonb`),
    createdAt: tz("created_at").notNull().defaultNow(),
  },
  (t) => [index("audit_log_created_idx").on(t.createdAt)],
);

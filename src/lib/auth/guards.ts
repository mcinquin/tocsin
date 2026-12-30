import "server-only";
import { headers } from "next/headers";
import { notFound, redirect } from "next/navigation";
import { cache } from "react";
import { getDb } from "@/lib/db/client";
import {
  getProjectAccess,
  getTeamMembership,
  listUserTeams,
  type ProjectAccess,
  type TeamMembership,
  type UserTeam,
} from "./access";
import { hasTeamRole, isGlobalAdmin, type TeamRole } from "./roles";
import { getAuth } from "./server";

/**
 * Server-side guards for pages, layouts and Server Actions. Authorization is always checked
 * against the database here (never only in `proxy`). Every Server Action must call one of them.
 */

export type AuthSession = NonNullable<Awaited<ReturnType<ReturnType<typeof getAuth>["api"]["getSession"]>>>;

/** Current session (deduplicated per request), or null. */
export const getSession = cache(async (): Promise<AuthSession | null> => {
  // Read the request first: it opts the route into dynamic rendering before Better Auth (and its
  // runtime secrets) is touched, so `next build` never instantiates it.
  const requestHeaders = await headers();
  return getAuth().api.getSession({ headers: requestHeaders });
});

/** Current session, or redirect to `/login`. */
export async function requireSession(): Promise<AuthSession> {
  const session = await getSession();
  if (!session) redirect("/login");
  return session;
}

/** True when the session user has the global `admin` role. */
export function isAdminSession(session: AuthSession): boolean {
  return isGlobalAdmin(session.user.role);
}

/** Current session of a global admin; other users get a 404 (the admin area is not revealed). */
export async function requireAdmin(): Promise<AuthSession> {
  const session = await requireSession();
  if (!isAdminSession(session)) notFound();
  return session;
}

/** Teams of a user with their role, personal team first. */
export async function getUserTeams(userId: string): Promise<UserTeam[]> {
  return listUserTeams(getDb(), userId);
}

/**
 * Current session + membership when the user has at least `minRole` on the team; otherwise 404.
 * Global admins are NOT implicitly members: pass `{ allowGlobalAdmin: true }` for admin tooling
 * (they then get an `owner`-equivalent synthetic membership).
 */
export async function requireTeamRole(
  teamId: string,
  minRole: TeamRole,
  options: { allowGlobalAdmin?: boolean } = {},
): Promise<{ session: AuthSession; membership: TeamMembership }> {
  const session = await requireSession();
  const membership = await getTeamMembership(getDb(), session.user.id, teamId);
  if (membership && hasTeamRole(membership.role, minRole)) return { session, membership };
  if (options.allowGlobalAdmin && isAdminSession(session)) {
    return {
      session,
      membership: membership
        ? { ...membership, role: "owner" }
        : { memberId: "", teamId, role: "owner", source: "manual" },
    };
  }
  notFound();
}

/** Current session + project access when the user has at least `minRole` on the project; otherwise 404. */
export async function requireProjectRole(
  projectId: string,
  minRole: TeamRole,
): Promise<{ session: AuthSession; access: ProjectAccess }> {
  const session = await requireSession();
  const access = await getProjectAccess(getDb(), session.user.id, projectId);
  if (!access || !hasTeamRole(access.role, minRole)) notFound();
  return { session, access };
}

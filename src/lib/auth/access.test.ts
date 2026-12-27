import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Database } from "@/lib/db/client";
import { projects } from "@/lib/db/schema";
import { createTestDb } from "@/lib/test/pglite";
import { getProjectAccess, getTeamMembership, listUserTeams } from "./access";
import { hasTeamRole } from "./roles";
import { insertMembership, insertTeam, insertUserWithPersonalTeam } from "./provisioning";

describe("data-level access", () => {
  let db: Database;
  let close: () => Promise<void>;
  const ids = { owner: "", viewer: "", outsider: "", team: "", project: "" };

  beforeAll(async () => {
    ({ db, close } = await createTestDb());
    const mk = (email: string) =>
      insertUserWithPersonalTeam(db, {
        email,
        name: email,
        role: "user",
        account: { providerId: "credential", passwordHash: "x" },
      });
    ids.owner = (await mk("owner@example.org")).userId;
    ids.viewer = (await mk("viewer@example.org")).userId;
    ids.outsider = (await mk("outsider@example.org")).userId;
    ids.team = (await insertTeam(db, { name: "Équipe Sécurité", ownerId: ids.owner })).id;
    await insertMembership(db, { organizationId: ids.team, userId: ids.viewer, role: "viewer", source: "manual" });
    const [project] = await db.insert(projects).values({ organizationId: ids.team, name: "API" }).returning();
    ids.project = project!.id;
  });
  afterAll(async () => close());

  it("returns memberships with their role", async () => {
    expect(await getTeamMembership(db, ids.viewer, ids.team)).toMatchObject({ role: "viewer", source: "manual" });
    expect(await getTeamMembership(db, ids.outsider, ids.team)).toBeNull();
  });

  it("lists the personal team first", async () => {
    const teams = await listUserTeams(db, ids.owner);
    expect(teams.map((t) => [t.isPersonal, t.role])).toEqual([
      [true, "owner"],
      [false, "owner"],
    ]);
    expect(teams[1]?.memberCount).toBe(2);
  });

  it("checks project access through the owning team and the role hierarchy", async () => {
    const roleOf = async (userId: string) => (await getProjectAccess(db, userId, ids.project))?.role;
    expect(hasTeamRole(await roleOf(ids.owner), "admin")).toBe(true);
    expect(hasTeamRole(await roleOf(ids.viewer), "viewer")).toBe(true);
    expect(hasTeamRole(await roleOf(ids.viewer), "member")).toBe(false);
    expect(await getProjectAccess(db, ids.outsider, ids.project)).toBeNull();
    expect(await getProjectAccess(db, ids.viewer, ids.project)).toMatchObject({ teamId: ids.team, role: "viewer" });
  });

  it("rejects unknown or malformed project ids", async () => {
    expect(await getProjectAccess(db, ids.owner, "00000000-0000-4000-8000-000000000000")).toBeNull();
    expect(await getProjectAccess(db, ids.owner, "not-a-uuid'; drop table projects;--")).toBeNull();
  });
});

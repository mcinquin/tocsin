import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Database } from "@/lib/db/client";
import { createTestDb } from "@/lib/test/pglite";
import { getTeamMembership } from "./access";
import { insertUserWithPersonalTeam } from "./provisioning";
import { addTeamMemberByEmail, createTeam, getTeamDetails, removeTeamMember, updateTeamMemberRole } from "./teams";

describe("team management rules", () => {
  let db: Database;
  let close: () => Promise<void>;
  let ownerId = "";
  let adminId = "";
  let teamId = "";

  beforeAll(async () => {
    ({ db, close } = await createTestDb());
    const mk = async (email: string) =>
      (
        await insertUserWithPersonalTeam(db, {
          email,
          name: email,
          role: "user",
          account: { providerId: "credential", passwordHash: "x" },
        })
      ).userId;
    ownerId = await mk("owner@example.org");
    adminId = await mk("admin@example.org");
    await mk("member@example.org");
    teamId = await createTeam(db, { name: "Équipe", userId: ownerId });
  });
  afterAll(async () => close());

  const memberIdOf = async (email: string) => {
    const details = await getTeamDetails(db, teamId);
    return details!.members.find((m) => m.email === email)!.memberId;
  };

  it("lets owners add admins and admins add members, but not owners", async () => {
    await addTeamMemberByEmail(db, {
      teamId,
      email: "ADMIN@example.org",
      role: "admin",
      actorUserId: ownerId,
      actorRole: "owner",
    });
    await expect(
      addTeamMemberByEmail(db, {
        teamId,
        email: "member@example.org",
        role: "owner",
        actorUserId: adminId,
        actorRole: "admin",
      }),
    ).rejects.toMatchObject({ code: "forbidden" });
    await addTeamMemberByEmail(db, {
      teamId,
      email: "member@example.org",
      role: "member",
      actorUserId: adminId,
      actorRole: "admin",
    });
    await expect(
      addTeamMemberByEmail(db, {
        teamId,
        email: "member@example.org",
        role: "member",
        actorUserId: adminId,
        actorRole: "admin",
      }),
    ).rejects.toMatchObject({ code: "already_member" });
    await expect(
      addTeamMemberByEmail(db, {
        teamId,
        email: "ghost@example.org",
        role: "member",
        actorUserId: adminId,
        actorRole: "admin",
      }),
    ).rejects.toMatchObject({ code: "user_not_found" });
    await expect(
      addTeamMemberByEmail(db, {
        teamId,
        email: "ghost@example.org",
        role: "member",
        actorUserId: adminId,
        actorRole: "member",
      }),
    ).rejects.toMatchObject({ code: "forbidden" });
  });

  it("protects the last owner and owner-only changes", async () => {
    const ownerMemberId = await memberIdOf("owner@example.org");
    await expect(
      updateTeamMemberRole(db, {
        teamId,
        memberId: ownerMemberId,
        role: "admin",
        actorUserId: ownerId,
        actorRole: "owner",
      }),
    ).rejects.toMatchObject({ code: "last_owner" });
    await expect(
      removeTeamMember(db, { teamId, memberId: ownerMemberId, actorUserId: ownerId, actorRole: "owner" }),
    ).rejects.toMatchObject({ code: "last_owner" });
    await expect(
      updateTeamMemberRole(db, {
        teamId,
        memberId: ownerMemberId,
        role: "viewer",
        actorUserId: adminId,
        actorRole: "admin",
      }),
    ).rejects.toMatchObject({ code: "forbidden" });
  });

  it("changes roles and removes members", async () => {
    const memberMemberId = await memberIdOf("member@example.org");
    await updateTeamMemberRole(db, {
      teamId,
      memberId: memberMemberId,
      role: "viewer",
      actorUserId: adminId,
      actorRole: "admin",
    });
    const details = await getTeamDetails(db, teamId);
    expect(details!.members.find((m) => m.email === "member@example.org")?.role).toBe("viewer");
    await removeTeamMember(db, { teamId, memberId: memberMemberId, actorUserId: adminId, actorRole: "admin" });
    const adminMemberId = await memberIdOf("admin@example.org");
    // Anyone may leave a team (here the admin leaves).
    await removeTeamMember(db, { teamId, memberId: adminMemberId, actorUserId: adminId, actorRole: "admin" });
    expect(await getTeamMembership(db, adminId, teamId)).toBeNull();
  });
});

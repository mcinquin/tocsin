import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Database } from "@/lib/db/client";
import { createTestDb } from "@/lib/test/pglite";
import { listUserTeams } from "./access";
import { insertMembership, insertUserWithPersonalTeam, renamePersonalTeam } from "./provisioning";

describe("personal teams", () => {
  let db: Database;
  let close: () => Promise<void>;

  beforeAll(async () => {
    ({ db, close } = await createTestDb());
  });
  afterAll(async () => close());

  const newUser = async (name: string) =>
    insertUserWithPersonalTeam(db, {
      email: `${name.toLowerCase()}@example.org`,
      name,
      role: "user",
      account: { providerId: "credential", passwordHash: "x" },
    });

  it("stores the owner's name, and renames only the team its owner created", async () => {
    const ada = await newUser("Ada");
    const bob = await newUser("Bob");
    // Bob is promoted owner of Ada's personal team: renaming Bob must not touch it.
    await insertMembership(db, {
      organizationId: ada.personalTeamId,
      userId: bob.userId,
      role: "owner",
      source: "manual",
    });

    const personalOf = async (userId: string) =>
      (await listUserTeams(db, userId)).filter((t) => t.isPersonal).map((t) => t.name);
    expect(await personalOf(ada.userId)).toEqual(["Ada"]);

    await renamePersonalTeam(db, bob.userId, "Robert");
    expect((await personalOf(bob.userId)).sort()).toEqual(["Ada", "Robert"]);
  });
});

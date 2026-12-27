import { describe, expect, it } from "vitest";
import alpine from "./__fixtures__/alpine.json";
import debian from "./__fixtures__/debian-dsa.json";
import bind9 from "./__fixtures__/debian-dsa-multi.json";
import { cvss3BaseScore } from "./cvss";
import { normalizeOsvTimestamp } from "./jobs";
import { parseOsvRecord, parseOsvRecords } from "./parse";

describe("cvss3BaseScore", () => {
  it.each([
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8],
    ["CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1],
    ["CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5],
    ["CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0],
  ])("%s → %s", (vector, score) => {
    expect(cvss3BaseScore(vector)?.score).toBe(score);
  });

  it("returns null for incomplete or non-v3 vectors", () => {
    expect(cvss3BaseScore("CVSS:3.1/AV:N/AC:L")).toBeNull();
    expect(cvss3BaseScore("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")).toBeNull();
    expect(cvss3BaseScore("AV:N/AC:L/Au:N/C:P/I:P/A:P")).toBeNull();
  });
});

describe("parseOsvRecord", () => {
  it("keeps only tracked distro releases and uses upstream as aliases (never related)", () => {
    const record = parseOsvRecord(debian, new Set(["Debian:12"]));
    expect(record).toMatchObject({
      source: "osv",
      sourceId: "DSA-5800-1",
      aliases: ["CVE-2024-9632", "DEBIAN-CVE-2024-9632"],
      kind: "vulnerability",
      title: "xorg-server - security update",
      publishedAt: new Date("2024-10-29T00:00:00Z"),
      modifiedAt: new Date("2026-11-20T01:19:10.274666900Z"),
      references: [{ url: "https://www.debian.org/security/2024/dsa-5800", tags: ["advisory"] }],
    });
    expect(record?.aliases).not.toContain("USN-7085-1");
    expect(record?.packages).toEqual([
      {
        ecosystem: "Debian:12",
        name: "xorg-server",
        purl: "pkg:deb/debian/xorg-server?arch=source&distro=bookworm",
        ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "2:21.1.7-3+deb12u8" }] }],
        versions: ["2:21.1.7-3", "2:21.1.7-3+deb12u7"],
        firstPatched: "2:21.1.7-3+deb12u8",
      },
      {
        ecosystem: "Debian:12",
        name: "xwayland",
        purl: "pkg:deb/debian/xwayland?arch=source&distro=bookworm",
        ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "2:22.1.9-1+deb12u1" }] }],
        firstPatched: "2:22.1.9-1+deb12u1",
      },
    ]);
    expect(record?.metrics).toBeUndefined();
  });

  it("returns null when no affected package is tracked, unless asked to keep it", () => {
    expect(parseOsvRecord(debian, new Set(["Debian:13", "Alpine:v3.20"]))).toBeNull();
    expect(parseOsvRecord(debian, new Set(["Debian:13"]), { keepUntracked: true })?.packages).toEqual([]);
  });

  it("parses Alpine advisories and scores CVSS v3 vectors (v4 ignored)", () => {
    const record = parseOsvRecord(alpine, new Set(["Alpine:v3.24"]));
    expect(record?.aliases).toEqual(["CVE-2026-119586"]);
    expect(record?.description).toContain("SQLite command-line shell");
    expect(record?.title).toBeUndefined();
    expect(record?.packages?.map((p) => `${p.ecosystem}/${p.name}@${p.firstPatched}`)).toEqual([
      "Alpine:v3.24/sqlite@3.54.1-r1",
    ]);
    expect(record?.metrics).toEqual([
      {
        provider: "osv",
        type: "secondary",
        version: "3.1",
        vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        baseScore: 8.1,
        severity: "HIGH",
      },
    ]);
  });

  it("marks withdrawn advisories", () => {
    const record = parseOsvRecord({ ...debian, withdrawn: "2026-12-01T00:00:00Z" }, new Set(["Debian:12"]));
    expect(record?.withdrawnAt).toEqual(new Date("2026-12-01T00:00:00Z"));
  });

  it("rejects records without id", () => {
    expect(() => parseOsvRecord({ affected: [] }, new Set())).toThrow();
  });
});

describe("parseOsvRecords", () => {
  const tracked = new Set(["Debian:12"]);

  it("splits a multi-CVE advisory into one record per CVE, each with every affected package", () => {
    const records = parseOsvRecords(bind9, tracked);
    expect(records.map((r) => r.sourceId)).toEqual([
      "DSA-5621-1#CVE-2023-4408",
      "DSA-5621-1#CVE-2023-50387",
      "DSA-5621-1#CVE-2023-50868",
      "DSA-5621-1#CVE-2023-5517",
      "DSA-5621-1#CVE-2023-5679",
    ]);
    const cves = ["CVE-2023-4408", "CVE-2023-50387", "CVE-2023-50868", "CVE-2023-5517", "CVE-2023-5679"];
    for (const record of records) {
      const cve = record.sourceId.split("#")[1] ?? "";
      // Only the ids that belong to this CVE: DEBIAN-CVE-2023-5517 must not end up on CVE-2023-4408.
      expect(record.aliases).toEqual([cve, `DEBIAN-CVE-${cve.slice(4)}`]);
      expect(record.advisory).toEqual({ id: "DSA-5621-1", cves });
      expect(record.packages?.map((p) => `${p.ecosystem}/${p.name}@${p.firstPatched}`)).toEqual([
        "Debian:12/bind9@1:9.18.24-1",
      ]);
      expect(record.references).toEqual([{ url: "https://www.debian.org/security/2024/dsa-5621", tags: ["advisory"] }]);
      // The advisory title describes the advisory, not the CVE.
      expect(record.title).toBeUndefined();
    }
  });

  it("keeps a single-CVE advisory under its own id", () => {
    expect(parseOsvRecords(debian, tracked)).toEqual([
      expect.objectContaining({
        sourceId: "DSA-5800-1",
        title: "xorg-server - security update",
        advisory: { id: "DSA-5800-1", cves: ["CVE-2024-9632"] },
      }),
    ]);
  });

  it("returns per-CVE records without packages when asked to keep untracked advisories", () => {
    expect(parseOsvRecords(bind9, new Set(["Debian:11"]))).toEqual([]);
    const untracked = parseOsvRecords(bind9, new Set(["Debian:11"]), { keepUntracked: true });
    expect(untracked).toHaveLength(5);
    expect(untracked.every((r) => r.packages?.length === 0)).toBe(true);
  });

  it("leaves CVE-keyed records and records without CVE alone", () => {
    expect(parseOsvRecords(alpine, new Set(["Alpine:v3.24"])).map((r) => r.sourceId)).toEqual([
      "ALPINE-CVE-2026-119586",
    ]);
    expect(parseOsvRecords({ ...bind9, id: "CVE-2023-4408", upstream: [] }, tracked)[0]).not.toHaveProperty("advisory");
    const noCve = parseOsvRecords({ ...bind9, upstream: [] }, tracked);
    expect(noCve.map((r) => [r.sourceId, r.advisory])).toEqual([["DSA-5621-1", undefined]]);
  });
});

describe("normalizeOsvTimestamp", () => {
  it("pads fractions so that strings sort chronologically", () => {
    expect(normalizeOsvTimestamp("2026-12-25T14:00:08.74208568Z")).toBe("2026-12-25T14:00:08.742085680Z");
    expect(normalizeOsvTimestamp("2024-06-04T04:00:19Z")).toBe("2024-06-04T04:00:19.000000000Z");
    expect(normalizeOsvTimestamp("garbage")).toBeNull();
    const later = normalizeOsvTimestamp("2026-12-25T14:00:08.74208568Z") ?? "";
    const earlier = normalizeOsvTimestamp("2026-12-25T14:00:08.7Z") ?? "";
    expect(later > earlier).toBe(true);
  });
});

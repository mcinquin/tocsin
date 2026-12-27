import { describe, expect, it } from "vitest";
import andConfigurations from "./__fixtures__/and-configurations.json";
import page from "./__fixtures__/cves-page.json";
import { splitDateWindows } from "./client";
import { parseNvdCve, parseNvdDate, splitCpe23 } from "./parse";

const [log4shell, rejected] = page.vulnerabilities.map((v) => v.cve);

describe("parseNvdCve", () => {
  const record = parseNvdCve(log4shell);

  it("maps identity, dates (UTC) and status", () => {
    expect(record).toMatchObject({
      source: "nvd",
      sourceId: "CVE-2021-44228",
      aliases: [],
      kind: "vulnerability",
      nvdStatus: "Analyzed",
      rejected: false,
    });
    expect(record.publishedAt?.toISOString()).toBe("2021-12-10T10:15:09.143Z");
    expect(record.description).toMatch(/^Apache Log4j2/);
  });

  it("keeps only CWE-n weaknesses", () => {
    expect(record.cwes).toEqual(expect.arrayContaining(["CWE-20", "CWE-400", "CWE-502", "CWE-917"]));
    expect(record.cwes?.every((c) => /^CWE-\d+$/.test(c))).toBe(true);
  });

  it("keeps every CVSS metric with its provider", () => {
    const summary = record.metrics?.map((m) => `${m.provider}|${m.type}|${m.version}|${m.baseScore}`);
    expect(summary).toEqual(
      expect.arrayContaining([
        "nvd|primary|2.0|9.3",
        "nvd|primary|3.1|10",
        "cisa-adp|secondary|3.1|10",
        "security@apache.org|secondary|4.0|10",
      ]),
    );
    expect(record.metrics?.find((m) => m.version === "2.0")).toMatchObject({
      vector: "AV:N/AC:M/Au:N/C:C/I:C/A:C",
      severity: "high",
    });
  });

  it("reads SSVC relayed by NVD", () => {
    expect(record.ssvc).toEqual({ exploitation: "active", automatable: "yes", technicalImpact: "total" });
  });

  it("keeps references with tags", () => {
    expect(record.references?.[2]?.tags).toContain("Exploit");
  });

  it("extracts vulnerable CPE products only, with ranges and escapes", () => {
    const products = record.products ?? [];
    expect(products.filter((p) => p.product === "log4j")).toHaveLength(3);
    expect(products.find((p) => p.product === "log4j")).toMatchObject({
      matchKind: "cpe",
      part: "a",
      vendor: "apache",
      versionStartIncluding: "2.0.1",
      versionEndExcluding: "2.3.1",
    });
    expect(products.find((p) => p.product === "log4j")?.versionExact).toBeUndefined();
    // Non-vulnerable platform CPE (hardware) of an AND configuration is ignored.
    expect(products.some((p) => p.part === "h")).toBe(false);
    expect(products.find((p) => p.vendor === "acme:corp")).toMatchObject({
      product: "widget:pro",
      versionExact: "2.0(1)",
    });
  });

  it("flags rejected CVEs", () => {
    const rec = parseNvdCve(rejected);
    expect(rec).toMatchObject({
      sourceId: "CVE-2023-99999",
      rejected: true,
      nvdStatus: "Rejected",
      metrics: [],
      products: [],
    });
    expect(rec.modifiedAt?.toISOString()).toBe("2024-01-02T03:04:05.678Z");
  });

  it("rejects malformed items", () => {
    expect(() => parseNvdCve({ foo: 1 })).toThrow();
  });
});

describe("parseNvdCve: AND configurations (platform conditions)", () => {
  const record = parseNvdCve(log4shell);
  const [zoom, archer, iosXe, agent] = andConfigurations.vulnerabilities.map((v) => parseNvdCve(v.cve));

  it("keeps OR configurations unconditional", () => {
    expect(record.products?.filter((p) => p.product === "log4j").every((p) => p.platforms === undefined)).toBe(true);
  });

  it("firmware on hardware: the firmware is affected on its (non-vulnerable) hardware", () => {
    expect(record.products?.find((p) => p.vendor === "siemens")).toMatchObject({
      part: "o",
      product: "6bk1602-0aa12-0tp0_firmware",
      platforms: [{ anyOf: [{ part: "h", vendor: "siemens", product: "6bk1602-0aa12-0tp0" }] }],
    });
    expect(archer?.products).toEqual([
      expect.objectContaining({
        product: "archer_ax21_firmware",
        versionEndExcluding: "1.1.4",
        platforms: [{ anyOf: [{ part: "h", vendor: "tp-link", product: "archer_ax21" }] }],
      }),
    ]);
  });

  it("application on OS: the application is affected, the OS is only a condition", () => {
    expect(zoom?.products).toEqual([
      expect.objectContaining({
        part: "a",
        vendor: "zoom",
        product: "meetings",
        platforms: [{ anyOf: [{ part: "o", vendor: "apple", product: "macos" }] }],
      }),
    ]);
  });

  it("OS on hardware: caps the platform list and unites single conditions of several configurations", () => {
    const products = iosXe?.products ?? [];
    expect(products.map((p) => p.versionExact)).toEqual(["17.3.1", "17.3.2", "16.12.4"]);
    const v17 = products[0]?.platforms?.[0];
    expect(v17?.anyOf).toHaveLength(10);
    expect(v17?.anyOf[0]).toEqual({ part: "h", vendor: "cisco", product: "catalyst_9200" });
    expect(v17?.more).toBe(2);
    expect(products[2]?.platforms).toEqual([
      {
        anyOf: [
          { part: "h", vendor: "cisco", product: "asr_1001-x" },
          { part: "h", vendor: "cisco", product: "isr_4321" },
        ],
      },
    ]);
  });

  it("an unconditional occurrence wins; negated nodes are ignored", () => {
    const products = agent?.products ?? [];
    expect(products.filter((p) => p.product === "agent")).toEqual([
      expect.not.objectContaining({ platforms: expect.anything() }),
    ]);
    expect(products.find((p) => p.product === "plugin")?.platforms).toEqual([
      { anyOf: [{ part: "a", vendor: "example", product: "agent" }] },
    ]);
  });
});

describe("helpers", () => {
  it("parses dates with or without zone", () => {
    expect(parseNvdDate("2024-04-12T08:15:06.230")?.toISOString()).toBe("2024-04-12T08:15:06.230Z");
    expect(parseNvdDate("2024-04-12T08:15:06.230+02:00")?.toISOString()).toBe("2024-04-12T06:15:06.230Z");
    expect(parseNvdDate(undefined)).toBeUndefined();
  });

  it("splits CPE 2.3 on unescaped colons", () => {
    expect(splitCpe23("cpe:2.3:a:foo\\:bar:baz:1.0:*:*:*:*:*:*:*").slice(0, 6)).toEqual([
      "cpe",
      "2.3",
      "a",
      "foo:bar",
      "baz",
      "1.0",
    ]);
    expect(splitCpe23("cpe:2.3:a:a\\\\:b:-")).toEqual(["cpe", "2.3", "a", "a\\", "b", "-"]);
  });

  it("splits date ranges into ≤119-day windows", () => {
    const start = new Date("2024-01-01T00:00:00Z");
    const end = new Date("2024-12-31T00:00:00Z");
    const windows = splitDateWindows(start, end);
    expect(windows).toHaveLength(4);
    expect(windows[0]?.start).toEqual(start);
    expect(windows.at(-1)?.end).toEqual(end);
    for (const w of windows) expect(w.end.getTime() - w.start.getTime()).toBeLessThanOrEqual(119 * 86_400_000);
    // Contiguous: each window starts where the previous one ends.
    expect(windows.slice(1).map((w) => w.start)).toEqual(windows.slice(0, -1).map((w) => w.end));
    expect(splitDateWindows(start, start)).toEqual([]);
  });
});

import { describe, expect, it } from "vitest";
import { assessPriority, severityFromScore } from "./priority";
import { normalizeId, pickCanonicalId } from "./ids";
import { normalizePackageName, normalizeEcosystem } from "./naming";

const base = {
  rejected: false,
  withdrawn: false,
  malware: false,
  cvssScore: 5,
  epssScore: 0.01,
  isKev: false,
  kevRansomware: false,
  ssvcExploitation: null,
  ssvcAutomatable: null,
  hasExploitRef: false,
} as const;

describe("assessPriority", () => {
  it.each([
    [{ ...base, rejected: true, isKev: true }, 0],
    [{ ...base, malware: true, cvssScore: null }, 1],
    [{ ...base, isKev: true }, 1],
    [{ ...base, ssvcExploitation: "active" as const }, 1],
    [{ ...base, epssScore: 0.6, cvssScore: 7.5 }, 1],
    [{ ...base, epssScore: 0.6, cvssScore: 5 }, 2],
    [{ ...base, cvssScore: 9.8, hasExploitRef: true }, 2],
    [{ ...base, cvssScore: 9.8 }, 3],
    [{ ...base, cvssScore: null }, 4],
  ])("case %#", (input, expected) => {
    expect(assessPriority(input).priority).toBe(expected);
  });

  it("flags unscored vulnerabilities", () => {
    expect(assessPriority({ ...base, cvssScore: null }).reasons).toContain("unscored");
  });
});

describe("helpers", () => {
  it("maps scores to severities", () => {
    expect([9, 7, 4, 0.1, 0, null].map(severityFromScore)).toEqual([
      "critical",
      "high",
      "medium",
      "low",
      "none",
      "unknown",
    ]);
  });

  it("normalizes ids and picks the canonical one", () => {
    expect(normalizeId(" cve-2024-12345 ")).toBe("CVE-2024-12345");
    expect(normalizeId("ghsa-29MW-wpgm-hmr9")).toBe("GHSA-29mw-wpgm-hmr9");
    expect(pickCanonicalId(["MAL-2024-1", "GHSA-29mw-wpgm-hmr9", "CVE-2024-0002"])).toBe("CVE-2024-0002");
  });

  it("normalizes package names per ecosystem", () => {
    expect(normalizeEcosystem("pip")).toBe("PyPI");
    expect(normalizePackageName("PyPI", "Django_REST.framework")).toBe("django-rest-framework");
    expect(normalizePackageName("Go", "github.com/Foo/Bar")).toBe("github.com/Foo/Bar");
  });
});

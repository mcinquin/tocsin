import { describe, expect, it } from "vitest";
import { safeRedirectPath } from "./redirect";

describe("safeRedirectPath", () => {
  it("keeps same-origin paths", () => {
    expect(safeRedirectPath("/projects/42?tab=vulns#x")).toBe("/projects/42?tab=vulns#x");
  });

  it.each([
    "https://evil.example",
    "//evil.example",
    "/\\evil.example",
    "javascript:alert(1)",
    "/\u0000x",
    undefined,
    42,
    "",
  ])("rejects %s", (value) => {
    expect(safeRedirectPath(value)).toBe("/");
  });
});

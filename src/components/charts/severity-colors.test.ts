import { describe, expect, it } from "vitest";
import { severityFromCvss } from "./severity-colors";

describe("severityFromCvss", () => {
  it("follows the CVSS qualitative scale", () => {
    expect([9.8, 9, 8.9, 7, 6.9, 4, 3.9, 0.1, 0].map(severityFromCvss)).toEqual([
      "critical",
      "critical",
      "high",
      "high",
      "medium",
      "medium",
      "low",
      "low",
      "unknown",
    ]);
  });
});

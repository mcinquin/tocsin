import { describe, expect, it } from "vitest";
import {
  HISTORY_FLOOR,
  historyLimit,
  historyProgress,
  historyStateSchema,
  nextHistoryWindow,
  parseHistoryState,
  startHistory,
  type HistoryState,
} from "./history";

const ANCHOR = "2026-12-27T12:00:00.000Z";
const at = (coveredFrom: string): HistoryState => ({ anchor: ANCHOR, coveredFrom });

/** Every window from a fresh start, as [start, end] ISO strings. */
function walk(years: number): Array<[string, string]> {
  let state = startHistory(new Date(ANCHOR));
  const windows: Array<[string, string]> = [];
  for (let window = nextHistoryWindow(state, years); window; window = nextHistoryWindow(state, years)) {
    windows.push([window.start.toISOString(), window.end.toISOString()]);
    state = { ...state, coveredFrom: window.start.toISOString() };
  }
  return windows;
}

describe("history tiers", () => {
  it("goes 7 days, 30 days, 90 days, one year, then one year per tier down to the limit", () => {
    expect(walk(3)).toEqual([
      ["2026-12-20T12:00:00.000Z", ANCHOR],
      ["2026-11-27T12:00:00.000Z", "2026-12-20T12:00:00.000Z"],
      ["2026-09-28T12:00:00.000Z", "2026-11-27T12:00:00.000Z"],
      ["2025-12-27T12:00:00.000Z", "2026-09-28T12:00:00.000Z"],
      ["2024-12-27T12:00:00.000Z", "2025-12-27T12:00:00.000Z"],
      ["2023-12-27T12:00:00.000Z", "2024-12-27T12:00:00.000Z"],
    ]);
  });

  it("clamps the last tier to the limit", () => {
    expect(walk(1).at(-1)).toEqual(["2025-12-27T12:00:00.000Z", "2026-09-28T12:00:00.000Z"]);
  });

  it("unlimited history stops at 1999", () => {
    const windows = walk(0);
    expect(windows.at(-1)?.[0]).toBe(HISTORY_FLOOR.toISOString());
    expect(windows.at(-2)?.[0]).toBe("1999-12-27T12:00:00.000Z");
    expect(windows).toHaveLength(4 + 27);
  });

  it("resumes from any covered date and extends when the limit grows", () => {
    expect(nextHistoryWindow(at("2026-12-01T00:00:00.000Z"), 0)).toEqual({
      start: new Date("2026-11-27T12:00:00.000Z"),
      end: new Date("2026-12-01T00:00:00.000Z"),
    });
    const done = at("2023-12-27T12:00:00.000Z");
    expect(nextHistoryWindow(done, 3)).toBeNull();
    expect(nextHistoryWindow(done, 4)?.start.toISOString()).toBe("2022-12-27T12:00:00.000Z");
  });

  it("limit: years before the anchor, never before 1999", () => {
    expect(historyLimit(new Date(ANCHOR), 5).toISOString()).toBe("2021-12-27T12:00:00.000Z");
    expect(historyLimit(new Date(ANCHOR), 40)).toEqual(HISTORY_FLOOR);
    expect(historyLimit(new Date(ANCHOR), 0)).toEqual(HISTORY_FLOOR);
  });
});

describe("history progress", () => {
  it("reports the covered share of the period", () => {
    expect(historyProgress(null, 2, new Date(ANCHOR))).toMatchObject({
      isStarted: false,
      coveredFrom: null,
      ratio: 0,
      isComplete: false,
    });
    expect(historyProgress(startHistory(new Date(ANCHOR)), 2)).toMatchObject({
      isStarted: true,
      coveredFrom: null,
      ratio: 0,
      isComplete: false,
    });
    expect(historyProgress(at("2025-12-27T12:00:00.000Z"), 2)).toMatchObject({ ratio: 0.5, isComplete: false });
    expect(historyProgress(at("2024-12-27T12:00:00.000Z"), 2)).toMatchObject({ ratio: 1, isComplete: true });
  });

  it("parses stored states, ignoring unreadable ones", () => {
    expect(parseHistoryState(JSON.stringify(at(ANCHOR)), historyStateSchema)).toEqual(at(ANCHOR));
    expect(parseHistoryState("not json", historyStateSchema)).toBeNull();
    expect(parseHistoryState(JSON.stringify({ anchor: ANCHOR }), historyStateSchema)).toBeNull();
    expect(parseHistoryState(null, historyStateSchema)).toBeNull();
  });
});

/** CVSS v3.x base score computation (FIRST specification), used when a source gives only the vector. */

const WEIGHTS = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
} as const;

/** CVSS 3.1 Roundup (avoids floating point artefacts). */
function roundUp31(value: number): number {
  const intInput = Math.round(value * 100_000);
  return intInput % 10_000 === 0 ? intInput / 100_000 : (Math.floor(intInput / 10_000) + 1) / 10;
}

const roundUp30 = (value: number): number => Math.ceil(value * 10) / 10;

/** Qualitative severity of a CVSS v3 / v4 score. */
export function cvssSeverity(score: number): "NONE" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" {
  if (score === 0) return "NONE";
  if (score < 4) return "LOW";
  if (score < 7) return "MEDIUM";
  if (score < 9) return "HIGH";
  return "CRITICAL";
}

/**
 * Base score of a CVSS v3.0 / v3.1 vector ("CVSS:3.1/AV:N/AC:L/…"), or null when the vector is not a
 * complete, valid v3 vector. Temporal / environmental metrics are ignored.
 */
export function cvss3BaseScore(vector: string): { version: "3.0" | "3.1"; score: number } | null {
  const [prefix, ...parts] = vector.trim().split("/");
  const version = prefix === "CVSS:3.1" ? "3.1" : prefix === "CVSS:3.0" ? "3.0" : null;
  if (!version) return null;
  const m = new Map<string, string>();
  for (const part of parts) {
    const [key, value] = part.split(":");
    if (key && value) m.set(key, value);
  }
  const pick = <T extends Record<string, number>>(table: T, key: string): number | undefined => {
    const value = m.get(key);
    return value !== undefined && value in table ? table[value as keyof T] : undefined;
  };
  const scope = m.get("S");
  if (scope !== "U" && scope !== "C") return null;
  const changed = scope === "C";
  const av = pick(WEIGHTS.AV, "AV");
  const ac = pick(WEIGHTS.AC, "AC");
  const ui = pick(WEIGHTS.UI, "UI");
  const pr = pick(changed ? { N: 0.85, L: 0.68, H: 0.5 } : { N: 0.85, L: 0.62, H: 0.27 }, "PR");
  const c = pick(WEIGHTS.CIA, "C");
  const i = pick(WEIGHTS.CIA, "I");
  const a = pick(WEIGHTS.CIA, "A");
  if (
    av === undefined ||
    ac === undefined ||
    ui === undefined ||
    pr === undefined ||
    c === undefined ||
    i === undefined ||
    a === undefined
  ) {
    return null;
  }
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  const exploitability = 8.22 * av * ac * pr * ui;
  if (impact <= 0) return { version, score: 0 };
  const roundUp = version === "3.1" ? roundUp31 : roundUp30;
  const raw = changed ? Math.min(1.08 * (impact + exploitability), 10) : Math.min(impact + exploitability, 10);
  return { version, score: roundUp(raw) };
}

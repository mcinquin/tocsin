import pino from "pino";
import { vi } from "vitest";
import type { Database } from "@/lib/db/client";
import { getEnv, type Env } from "@/lib/env";
import type { JobContext } from "@/worker/jobs/types";

/** Job context for connector tests: silent logger, recorded `send` calls. */
export function makeJobContext(db: Database, env: Partial<Env> = {}) {
  const send = vi.fn<JobContext["send"]>(async () => undefined);
  const ctx: JobContext = {
    db,
    env: { ...getEnv(), NVD_API_KEY: "test-key", ...env },
    log: pino({ level: "silent" }),
    send,
  };
  return { ctx, send };
}

/** Ids passed to every `vuln.merge` enqueued through `send`. */
export function mergedIds(send: ReturnType<typeof makeJobContext>["send"]): string[] {
  return send.mock.calls
    .filter(([queue]) => queue === "vuln.merge")
    .flatMap(([, data]) => (data as { ids: string[] }).ids);
}

/** JSON Response helper for mocked fetch. */
export const jsonResponse = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

/** Empty NVD page (unknown CVE). */
export const emptyNvdPage = {
  resultsPerPage: 0,
  startIndex: 0,
  totalResults: 0,
  format: "NVD_CVE",
  version: "2.0",
  vulnerabilities: [],
};

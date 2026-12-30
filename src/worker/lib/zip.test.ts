import { mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { makeZip } from "@/lib/test/make-zip";
import { extractSingleNestedZip, walkZipJson } from "./zip";

describe("zip helpers (yauzl)", () => {
  let dir: string;
  beforeAll(async () => {
    dir = await mkdtemp(path.join(os.tmpdir(), "tocsin-zip-test-"));
  });
  afterAll(async () => rm(dir, { recursive: true, force: true }));

  it("walks JSON entries in order, skipping other files", async () => {
    const file = path.join(dir, "flat.zip");
    await writeFile(file, makeZip({ "deltaCves/a.json": '{"a":1}', "README.md": "x", "deltaCves/b.json": '{"b":2}' }));
    const seen: string[] = [];
    for await (const entry of walkZipJson(file)) seen.push(`${entry.name}=${entry.text}`);
    expect(seen).toEqual(['deltaCves/a.json={"a":1}', 'deltaCves/b.json={"b":2}']);
  });

  it("recurses into nested archives and removes the extracted temp file", async () => {
    const inner = makeZip({ "cves/2026/0xxx/CVE-2026-0001.json": "{}", "cves/2026/0xxx/CVE-2026-0002.json": "[]" });
    const file = path.join(dir, "nested.zip");
    await writeFile(file, makeZip({ "cves.zip": inner }));
    const names: string[] = [];
    for await (const entry of walkZipJson(file)) names.push(entry.name);
    expect(names).toEqual(["cves.zip!cves/2026/0xxx/CVE-2026-0001.json", "cves.zip!cves/2026/0xxx/CVE-2026-0002.json"]);
    expect((await readdir(dir)).sort()).toEqual(["flat.zip", "nested.zip"]);
  });

  it("applies the filter before reading entries (resume)", async () => {
    const file = path.join(dir, "flat.zip");
    let position = 0;
    const names: string[] = [];
    for await (const entry of walkZipJson(file, { filter: () => position++ >= 1 })) names.push(entry.name);
    expect(names).toEqual(["deltaCves/b.json"]);
  });

  it("extracts a single nested zip to a file", async () => {
    const dest = path.join(dir, "inner.zip");
    expect(await extractSingleNestedZip(path.join(dir, "nested.zip"), dest)).toBe(true);
    const names: string[] = [];
    for await (const entry of walkZipJson(dest)) names.push(entry.name);
    expect(names).toHaveLength(2);
    expect(await extractSingleNestedZip(path.join(dir, "flat.zip"), path.join(dir, "none.zip"))).toBe(false);
  });

  it("handles an empty archive (e.g. the 0000Z delta)", async () => {
    const file = path.join(dir, "empty.zip");
    await writeFile(file, makeZip({}));
    const names: string[] = [];
    for await (const entry of walkZipJson(file)) names.push(entry.name);
    expect(names).toEqual([]);
  });
});

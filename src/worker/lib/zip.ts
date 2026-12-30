import { createWriteStream } from "node:fs";
import { mkdir, rename, rm, stat } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import type { ReadableStream as WebReadableStream } from "node:stream/web";
import yauzl from "yauzl";
import { logger } from "@/lib/logger";
import { HttpError } from "@/worker/lib/http";

const USER_AGENT = "tocsin (self-hosted vulnerability aggregator)";
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** Per-source scratch directory under the OS temp dir (created on demand). */
export async function scratchDir(name: string): Promise<string> {
  const dir = path.join(os.tmpdir(), `tocsin-${name}`);
  await mkdir(dir, { recursive: true });
  return dir;
}

/** True when `file` exists. */
export async function fileExists(file: string): Promise<boolean> {
  return stat(file).then(
    () => true,
    () => false,
  );
}

export interface DownloadOptions {
  attempts?: number;
  /** Abort an attempt when no byte arrives for this long. */
  idleTimeoutMs?: number;
  headers?: Record<string, string>;
}

/**
 * Stream `url` to `dest` without buffering it in memory (writes `dest.part`, then renames).
 * Retries network errors and 5xx/429; throws HttpError on other non-2xx responses.
 * Returns the number of bytes written.
 */
export async function downloadToFile(url: string, dest: string, options: DownloadOptions = {}): Promise<number> {
  const { attempts = 3, idleTimeoutMs = 120_000, headers } = options;
  const part = `${dest}.part`;
  let lastError: unknown;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    const controller = new AbortController();
    let idle: NodeJS.Timeout | undefined;
    const arm = () => {
      clearTimeout(idle);
      idle = setTimeout(() => controller.abort(new Error(`No data for ${idleTimeoutMs} ms`)), idleTimeoutMs);
    };
    try {
      arm();
      const response = await fetch(url, {
        headers: { "user-agent": USER_AGENT, ...headers },
        signal: controller.signal,
      });
      if (!response.ok || !response.body) {
        const error = new HttpError(`HTTP ${response.status} for ${url}`, response.status, url);
        if (response.status < 500 && response.status !== 429) throw error;
        throw Object.assign(error, { transient: true });
      }
      let bytes = 0;
      const body = Readable.fromWeb(response.body as unknown as WebReadableStream);
      body.on("data", (chunk: Buffer) => {
        bytes += chunk.length;
        arm();
      });
      await pipeline(body, createWriteStream(part));
      await rename(part, dest);
      return bytes;
    } catch (error) {
      await rm(part, { force: true });
      if (error instanceof HttpError && !(error as HttpError & { transient?: boolean }).transient) throw error;
      lastError = error;
      if (attempt < attempts) {
        logger.warn({ url, attempt, err: String(error) }, "Download failed, retrying");
        await sleep(5000 * attempt);
      }
    } finally {
      clearTimeout(idle);
    }
  }
  throw lastError instanceof Error ? lastError : new Error(String(lastError));
}

/** A JSON file found while walking a zip archive. */
export interface ZipJsonEntry {
  /** Path inside the (possibly nested) archive. */
  name: string;
  /** Raw file content (UTF-8). */
  text: string;
}

async function readEntry(zip: yauzl.ZipFile, entry: yauzl.Entry): Promise<Buffer> {
  const stream = await zip.openReadStreamPromise(entry);
  const chunks: Buffer[] = [];
  for await (const chunk of stream) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks);
}

export interface WalkOptions {
  /** Directory for extracted nested archives (defaults to the archive's directory). */
  tmpDir?: string;
  /** Skip entries whose name does not pass this filter (before reading them). */
  filter?: (name: string) => boolean;
}

/**
 * Walk every `.json` file of a zip archive on disk, in archive order, one entry at a time.
 * Nested `.zip` entries (the CVE List baseline is a zip containing `cves.zip`) are extracted to a
 * temporary file by streaming and walked recursively, then deleted. Never loads an archive in memory;
 * only the current JSON file is buffered.
 */
export async function* walkZipJson(file: string, options: WalkOptions = {}): AsyncGenerator<ZipJsonEntry> {
  const zip = await yauzl.openPromise(file, { lazyEntries: true, autoClose: false });
  try {
    for await (const entry of zip.eachEntry()) {
      const name = entry.fileName;
      if (name.endsWith("/")) continue;
      const lower = name.toLowerCase();
      if (lower.endsWith(".zip")) {
        const dir = options.tmpDir ?? path.dirname(file);
        const nested = path.join(dir, `${path.basename(file)}.${path.basename(name)}`);
        await pipeline(await zip.openReadStreamPromise(entry), createWriteStream(nested));
        try {
          for await (const inner of walkZipJson(nested, options)) yield { ...inner, name: `${name}!${inner.name}` };
        } finally {
          await rm(nested, { force: true });
        }
        continue;
      }
      if (!lower.endsWith(".json") || (options.filter && !options.filter(name))) continue;
      yield { name, text: (await readEntry(zip, entry)).toString("utf8") };
    }
  } finally {
    zip.close();
  }
}

/**
 * When `file` is a zip holding a single nested zip (CVE List baseline), extract that inner archive to
 * `dest` by streaming and return true; return false when the archive has no nested zip.
 * Writes `dest.part` first so an existing `dest` is always complete.
 */
export async function extractSingleNestedZip(file: string, dest: string): Promise<boolean> {
  const zip = await yauzl.openPromise(file, { lazyEntries: true, autoClose: false });
  try {
    for await (const entry of zip.eachEntry()) {
      if (!entry.fileName.toLowerCase().endsWith(".zip")) continue;
      await pipeline(await zip.openReadStreamPromise(entry), createWriteStream(`${dest}.part`));
      await rename(`${dest}.part`, dest);
      return true;
    }
    return false;
  } finally {
    zip.close();
  }
}

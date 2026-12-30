import { logger } from "@/lib/logger";

/** Error raised for non-retryable HTTP failures (most 4xx). */
export class HttpError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly url: string,
  ) {
    super(message);
    this.name = "HttpError";
  }
}

export interface RetryOptions {
  /** Total attempts including the first one. */
  attempts?: number;
  /** Base delay in ms; attempt n waits base * 2^(n-1) plus jitter (or Retry-After when given). */
  baseDelayMs?: number;
  /** Timeout for one attempt, body included. */
  timeoutMs?: number;
  /** Status codes considered transient besides 5xx and 429. */
  retryOn?: number[];
  headers?: Record<string, string>;
  method?: string;
  body?: string;
  /** Called before each attempt, e.g. a RateGate.wait. */
  beforeAttempt?: () => Promise<void>;
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * fetch() with timeout, exponential backoff with jitter, and Retry-After support.
 * Retries network errors, 5xx, 429 and `retryOn`; throws HttpError on other non-2xx responses.
 * The body is fully read under the same timeout; the returned Response is buffered in memory.
 */
export async function fetchWithRetry(url: string, options: RetryOptions = {}): Promise<Response> {
  const {
    attempts = 4,
    baseDelayMs = 2000,
    timeoutMs = 90_000,
    retryOn = [],
    headers,
    method,
    body,
    beforeAttempt,
  } = options;
  let lastError: unknown;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    await beforeAttempt?.();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error(`Timeout after ${timeoutMs} ms`)), timeoutMs);
    try {
      const response = await fetch(url, {
        method,
        body,
        headers: { "user-agent": "tocsin (self-hosted vulnerability aggregator)", ...headers },
        signal: controller.signal,
      });
      if (response.ok) {
        // Read the body under the same timeout, then hand back a fresh Response.
        const buffer = await response.arrayBuffer();
        return new Response(buffer, {
          status: response.status,
          statusText: response.statusText,
          headers: response.headers,
        });
      }
      const transient = response.status >= 500 || response.status === 429 || retryOn.includes(response.status);
      const detail = response.headers.get("message") ?? (await response.text().catch(() => "")).slice(0, 300);
      const error = new HttpError(
        `HTTP ${response.status} for ${url}${detail ? `: ${detail}` : ""}`,
        response.status,
        url,
      );
      if (!transient || attempt === attempts) throw error;
      lastError = error;
      const retryAfter = Number(response.headers.get("retry-after"));
      await sleep(Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter * 1000 : backoff(baseDelayMs, attempt));
    } catch (error) {
      if (error instanceof HttpError) throw error;
      lastError = error;
      if (attempt === attempts) break;
      logger.warn({ url, attempt, err: String(error) }, "HTTP attempt failed, retrying");
      await sleep(backoff(baseDelayMs, attempt));
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastError instanceof Error ? lastError : new Error(String(lastError));
}

function backoff(base: number, attempt: number): number {
  return base * 2 ** (attempt - 1) + Math.floor(Math.random() * base);
}

/**
 * Serializes calls so that two requests are at least `intervalMs` apart (process-wide per gate).
 * NVD: 6 s without key, 0.6 s with key.
 */
export class RateGate {
  #next = 0;
  #chain: Promise<void> = Promise.resolve();

  constructor(private readonly intervalMs: number) {}

  wait = (): Promise<void> => {
    const turn = this.#chain.then(async () => {
      const delay = this.#next - Date.now();
      if (delay > 0) await sleep(delay);
      this.#next = Date.now() + this.intervalMs;
    });
    this.#chain = turn.catch(() => undefined);
    return turn;
  };
}

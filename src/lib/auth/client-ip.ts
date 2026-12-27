import type { Env } from "@/lib/env";

/**
 * Header Next.js fills with the TCP peer address when the request does not carry one
 * (`base-server.js`: `x-forwarded-for ??= socket.remoteAddress`).
 */
export const DEFAULT_CLIENT_IP_HEADER = "x-forwarded-for";

export interface ClientIpOptions {
  ipAddressHeaders: string[];
  trustedProxies?: string[];
}

/**
 * Better Auth `advanced.ipAddress` options: where the client IP used for rate limiting and
 * session tracking comes from.
 *
 * - `TRUSTED_PROXY_IP_HEADER` unset: `x-forwarded-for`, accepted only when it holds a single
 *   address. That is the TCP peer filled in by Next.js, or the value of a reverse proxy that
 *   overwrites the header (Caddy's default, nginx `$remote_addr`). A chain appended by a proxy
 *   (`client, proxy`) is ignored and the request falls into a shared per-path bucket.
 * - `TRUSTED_PROXY_IP_HEADER` set: only that header is read (e.g. `x-real-ip`).
 * - `TRUSTED_PROXIES` set: multi-value chains are walked right to left, skipping those proxies,
 *   so an appended `X-Forwarded-For` (nginx `$proxy_add_x_forwarded_for`) resolves to the client.
 *
 * Every option assumes the app is reachable only through the proxy (compose binds 127.0.0.1).
 */
export function clientIpOptions(env: Pick<Env, "TRUSTED_PROXY_IP_HEADER" | "TRUSTED_PROXIES">): ClientIpOptions {
  return {
    ipAddressHeaders: [env.TRUSTED_PROXY_IP_HEADER ?? DEFAULT_CLIENT_IP_HEADER],
    ...(env.TRUSTED_PROXIES.length > 0 ? { trustedProxies: [...env.TRUSTED_PROXIES] } : {}),
  };
}

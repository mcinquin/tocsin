/** Request header carrying the per-request nonce to the root layout (inline theme script). */
export const NONCE_HEADER = "x-nonce";

/** Random per-request nonce for inline scripts. */
export function createNonce(): string {
  return Buffer.from(crypto.randomUUID()).toString("base64");
}

/**
 * Content-Security-Policy header value. Scripts need the request nonce (`'strict-dynamic'` lets
 * the nonced Next.js runtime load its chunks); Next.js adds the nonce to its own scripts.
 *
 * Styles stay `'unsafe-inline'` without a nonce: server-rendered `style="…"` attributes (bars,
 * charts, progress) cannot carry one, and a nonce in `style-src` would disable `'unsafe-inline'`.
 */
export function buildContentSecurityPolicy(nonce: string, isDev = process.env.NODE_ENV === "development"): string {
  return [
    "default-src 'self'",
    // React needs eval in development only (server error stacks in the browser).
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${isDev ? " 'unsafe-eval'" : ""}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' blob: data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");
}

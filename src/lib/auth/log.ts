/**
 * Lazy access to the shared pino logger. `@/lib/logger` reads the environment at import time,
 * which breaks `next build` (page data collection runs with NODE_ENV=production and no secrets),
 * so route modules must not import it statically.
 */
export async function logServerEvent(
  level: "info" | "warn" | "error",
  context: Record<string, unknown>,
  message: string,
): Promise<void> {
  try {
    const { logger } = await import("@/lib/logger");
    logger[level](context, message);
  } catch {
    // Logging must never break the request.
  }
}

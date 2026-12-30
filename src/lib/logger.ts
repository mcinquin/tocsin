import pino from "pino";

const LEVELS = new Set(["fatal", "error", "warn", "info", "debug", "trace"]);

/**
 * Structured JSON logger shared by the web app and the worker.
 * Reads LOG_LEVEL directly (not getEnv()) so importing it never validates secrets at build time.
 */
export const logger = pino({
  level: LEVELS.has(process.env.LOG_LEVEL ?? "") ? process.env.LOG_LEVEL : "info",
  base: { app: "tocsin" },
  redact: {
    paths: ["*.password", "*.apiKey", "*.token", "*.authorization", "headers.authorization"],
    censor: "[redacted]",
  },
});

export type Logger = typeof logger;

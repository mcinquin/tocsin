import "server-only";
import { createAuth, type Auth } from "./config";

let instance: Auth | undefined;

/**
 * Lazily created Better Auth instance (never at import time, so `next build` does not need
 * runtime secrets or a database).
 */
export function getAuth(): Auth {
  instance ??= createAuth();
  return instance;
}

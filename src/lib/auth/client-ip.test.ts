import { afterEach, describe, expect, it, vi } from "vitest";
import { getEnv, resetEnvCache } from "@/lib/env";
import { clientIpOptions } from "./client-ip";
import { createTestAuth, testEnv } from "./testing";

type TestAuth = Awaited<ReturnType<typeof createTestAuth>>["auth"];

function signIn(auth: TestAuth, headers: Record<string, string>) {
  return auth.handler(
    new Request("http://localhost:3000/api/auth/sign-in/email", {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify({ email: "nobody@example.org", password: "wrong-password-123" }),
    }),
  );
}

describe("clientIpOptions", () => {
  it("defaults to a single-value X-Forwarded-For without trusted proxies", () => {
    expect(clientIpOptions({ TRUSTED_PROXY_IP_HEADER: undefined, TRUSTED_PROXIES: [] })).toEqual({
      ipAddressHeaders: ["x-forwarded-for"],
    });
  });

  it("uses the configured header and trusted proxies", () => {
    expect(clientIpOptions({ TRUSTED_PROXY_IP_HEADER: "x-real-ip", TRUSTED_PROXIES: ["10.0.0.0/24", "::1"] })).toEqual({
      ipAddressHeaders: ["x-real-ip"],
      trustedProxies: ["10.0.0.0/24", "::1"],
    });
  });
});

describe("env parsing", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    resetEnvCache();
  });

  it("normalises the header name and splits the proxy list", () => {
    vi.stubEnv("TRUSTED_PROXY_IP_HEADER", " X-Real-IP ");
    vi.stubEnv("TRUSTED_PROXIES", "172.18.0.0/16, 10.0.0.5");
    resetEnvCache();
    expect(getEnv()).toMatchObject({
      TRUSTED_PROXY_IP_HEADER: "x-real-ip",
      TRUSTED_PROXIES: ["172.18.0.0/16", "10.0.0.5"],
    });
  });

  it("rejects invalid values", () => {
    vi.stubEnv("TRUSTED_PROXIES", "10.0.0.0/24,proxy.local");
    resetEnvCache();
    expect(() => getEnv()).toThrow(/TRUSTED_PROXIES/);
    vi.stubEnv("TRUSTED_PROXIES", "");
    vi.stubEnv("TRUSTED_PROXY_IP_HEADER", "x-real-ip: 1.2.3.4");
    resetEnvCache();
    expect(() => getEnv()).toThrow(/TRUSTED_PROXY_IP_HEADER/);
  });
});

describe("sign-in rate limiting by client IP", () => {
  let cleanup: (() => Promise<void>) | undefined;
  afterEach(async () => {
    await cleanup?.();
    cleanup = undefined;
  });

  it("keys on the configured header and ignores a client-supplied X-Forwarded-For", async () => {
    const { auth, close } = await createTestAuth({
      env: testEnv({ TRUSTED_PROXY_IP_HEADER: "x-real-ip", TRUSTED_PROXIES: [] }),
    });
    cleanup = close;
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++)
      statuses.push((await signIn(auth, { "x-real-ip": "198.51.100.7", "x-forwarded-for": `203.0.113.${i}` })).status);
    expect(statuses.slice(0, 5).every((s) => s === 401)).toBe(true);
    expect(statuses[5]).toBe(429);
    expect((await signIn(auth, { "x-real-ip": "198.51.100.8" })).status).toBe(401);
  });

  it("resolves an appended X-Forwarded-For chain to the client when proxies are trusted", async () => {
    const { auth, close } = await createTestAuth({
      env: testEnv({ TRUSTED_PROXY_IP_HEADER: undefined, TRUSTED_PROXIES: ["10.0.0.2"] }),
    });
    cleanup = close;
    const statuses: number[] = [];
    // The left-most value is forged by the client; the proxy appended the real peer.
    for (let i = 0; i < 6; i++)
      statuses.push((await signIn(auth, { "x-forwarded-for": `203.0.113.${i}, 198.51.100.9` })).status);
    expect(statuses[5]).toBe(429);
    expect((await signIn(auth, { "x-forwarded-for": "203.0.113.1, 198.51.100.10" })).status).toBe(401);
  });
});

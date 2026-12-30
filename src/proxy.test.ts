import { NextRequest } from "next/server";
import { describe, expect, it } from "vitest";
import { buildContentSecurityPolicy, NONCE_HEADER } from "@/lib/csp";
import { proxy } from "./proxy";

function visit(pathname: string) {
  return proxy(new NextRequest(new URL(pathname, "http://localhost")));
}

describe("proxy", () => {
  it("sets a nonce-based policy and hands the same nonce to the page", () => {
    const response = visit("/dashboard");
    const csp = response.headers.get("content-security-policy");
    const nonce = response.headers.get(`x-middleware-request-${NONCE_HEADER}`);

    expect(nonce).toBeTruthy();
    expect(csp).toContain(`script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`);
    expect(csp).toContain("frame-ancestors 'none'");
    // Next.js reads the policy from the request to nonce its own scripts.
    expect(response.headers.get("x-middleware-request-content-security-policy")).toBe(csp);
  });

  it("draws a fresh nonce for every request", () => {
    const first = visit("/").headers.get(`x-middleware-request-${NONCE_HEADER}`);
    const second = visit("/").headers.get(`x-middleware-request-${NONCE_HEADER}`);
    expect(first).not.toBe(second);
  });
});

describe("buildContentSecurityPolicy", () => {
  it("allows eval in development only", () => {
    expect(buildContentSecurityPolicy("n", true)).toContain("'unsafe-eval'");
    expect(buildContentSecurityPolicy("n", false)).not.toContain("'unsafe-eval'");
  });

  it("keeps inline styles without a nonce, which would disable 'unsafe-inline'", () => {
    const styleSrc = buildContentSecurityPolicy("n", false)
      .split("; ")
      .find((d) => d.startsWith("style-src"));
    expect(styleSrc).toBe("style-src 'self' 'unsafe-inline'");
  });
});

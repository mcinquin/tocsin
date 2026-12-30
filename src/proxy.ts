import { NextResponse, type NextRequest } from "next/server";
import { buildContentSecurityPolicy, createNonce, NONCE_HEADER } from "@/lib/csp";

/**
 * Sets a nonce-based Content-Security-Policy on every page. The nonce and the policy also go on
 * the request: Next.js reads the policy to nonce its own scripts, the root layout reads the nonce.
 */
export function proxy(request: NextRequest): NextResponse {
  const nonce = createNonce();
  const csp = buildContentSecurityPolicy(nonce);

  const requestHeaders = new Headers(request.headers);
  requestHeaders.set(NONCE_HEADER, nonce);
  requestHeaders.set("Content-Security-Policy", csp);

  const response = NextResponse.next({ request: { headers: requestHeaders } });
  response.headers.set("Content-Security-Policy", csp);
  return response;
}

export const config = {
  matcher: [
    {
      // Pages only: API routes, build assets and static files do not need a policy.
      source: "/((?!api/|_next/static|_next/image|.*\\.(?:ico|png|svg|webp|jpg|jpeg|gif|txt|xml)$).*)",
      // Prefetches render no HTML the browser would execute.
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
};

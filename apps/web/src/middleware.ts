import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";

/**
 * The browser `EventSource` API cannot attach Authorization/X-API-Key headers
 * to the SSE request. When the API is protected with `ARGUS_API_KEY`, mirror the
 * key into an HttpOnly same-origin cookie so normal fetches and the telemetry
 * stream authenticate through the Next.js rewrite without exposing the secret
 * to client-side JavaScript.
 *
 * The backend accepts this cookie via `API_KEY_COOKIE` in
 * `apps/api/routers/assessments.py`.
 */
export const API_KEY_COOKIE = "argus_api_key";

export function middleware(request: NextRequest) {
  const response = NextResponse.next();
  const apiKey = (process.env.ARGUS_API_KEY || process.env.API_KEY || "").trim();

  if (apiKey && request.cookies.get(API_KEY_COOKIE)?.value !== apiKey) {
    response.cookies.set(API_KEY_COOKIE, apiKey, {
      httpOnly: true,
      sameSite: "lax",
      path: "/",
    });
  }

  return response;
}

export const config = {
  // Skip static assets; every page and API rewrite still passes through.
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
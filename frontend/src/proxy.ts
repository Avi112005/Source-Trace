import { NextResponse, type NextRequest } from "next/server";

// A fresh nonce per request: only scripts carrying it (Next.js's own, which it tags
// automatically, and the theme script) may run. No 'unsafe-inline' for scripts, so an
// injected <script> or inline handler cannot execute (audit L7).

function origin(url: string | undefined): string {
  try {
    return url ? new URL(url).origin : "";
  } catch {
    return "";
  }
}

const apiOrigin = origin(process.env.NEXT_PUBLIC_API_URL ?? "http://127.0.0.1:8000");
const supabaseOrigin = origin(process.env.NEXT_PUBLIC_SUPABASE_URL);
// Cloudflare Turnstile (anti-bot check on sign-in), allowed only when configured.
const turnstile = process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY ? " https://challenges.cloudflare.com" : "";
const isDev = process.env.NODE_ENV === "development";

function policy(nonce: string): string {
  return [
    "default-src 'self'",
    // React uses eval for dev-only debugging; production does not.
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${isDev ? " 'unsafe-eval'" : ""}${turnstile}`,
    // Style attributes are set by React/animations; styles cannot run code.
    "style-src 'self' 'unsafe-inline'",
    `img-src 'self' data: blob: ${apiOrigin}`,
    "font-src 'self'",
    `connect-src 'self' ${apiOrigin} ${supabaseOrigin}${turnstile}${isDev ? " ws:" : ""}`,
    `frame-src${turnstile || " 'none'"}`,
    "media-src 'self' blob:",
    "worker-src 'self' blob:",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");
}

export function proxy(request: NextRequest) {
  const nonce = Buffer.from(crypto.randomUUID()).toString("base64");
  const csp = policy(nonce);

  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("x-nonce", nonce);
  requestHeaders.set("Content-Security-Policy", csp);

  const response = NextResponse.next({ request: { headers: requestHeaders } });
  response.headers.set("Content-Security-Policy", csp);
  return response;
}

export const config = {
  matcher: [
    {
      source: "/((?!api|_next/static|_next/image|favicon.ico).*)",
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
};

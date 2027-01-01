import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import { AuthError } from "@/lib/supabase-errors";
import { getCaptchaToken } from "@/lib/turnstile";

export { AuthError };

/* Supabase Auth, used only for anonymous sign-in. Each visitor gets a real
   Supabase user (no email or password), and every API call carries that
   user's short-lived access token, which the backend verifies.

   Both values are public by design (the anon/publishable key is meant for
   browsers); they come from env, never from code. */

const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
const anonKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
// Cloudflare Turnstile site key (public). When set, every new anonymous sign-in
// carries a CAPTCHA token that Supabase verifies with the secret key it holds.
const turnstileSiteKey = process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY;

let client: SupabaseClient | null = null;

export function supabase(): SupabaseClient {
  if (!url || !anonKey) throw new AuthError("Sign-in isn't configured (missing Supabase settings).");
  client ??= createClient(url, anonKey, {
    auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: false, storageKey: "source-trace-auth" },
  });
  return client;
}

let pendingSignIn: Promise<string> | null = null;

/** A valid access token for this visitor, signing in anonymously the first time. */
export async function getAccessToken(): Promise<string> {
  const sb = supabase();
  const { data } = await sb.auth.getSession(); // refreshes an expired session when it can
  if (data.session?.access_token) return data.session.access_token;

  // One sign-in at a time, even if several requests start together.
  pendingSignIn ??= (async () => {
    const captchaToken = turnstileSiteKey ? await getCaptchaToken(turnstileSiteKey) : undefined;
    const { data: d, error } = await sb.auth.signInAnonymously(captchaToken ? { options: { captchaToken } } : undefined);
    if (error?.code === "anonymous_provider_disabled")
      throw new AuthError("Sign-in is turned off for this site (anonymous sign-ins are disabled in Supabase).");
    if (error?.code === "captcha_failed")
      throw new AuthError("The anti-bot check didn't pass. Reload the page to try again.");
    if (error?.status === 429) throw new AuthError("Too many new sessions from this network. Wait a few minutes, then reload.");
    if (error || !d.session) throw new AuthError();
    return d.session.access_token;
  })().finally(() => {
    pendingSignIn = null;
  });
  return pendingSignIn;
}

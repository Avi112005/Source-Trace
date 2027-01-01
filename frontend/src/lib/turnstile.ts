/* Cloudflare Turnstile, loaded directly (no extra npm package).

   A fresh, single-use token is requested only when a new visitor is about to be
   signed in anonymously. Supabase verifies it server-side with the secret key,
   which lives only in the Supabase dashboard, never in this codebase.

   "interaction-only" keeps the widget invisible unless Cloudflare decides a
   visitor needs to click; then it appears in a small slot at the bottom. */

import { AuthError } from "@/lib/supabase-errors";

interface TurnstileApi {
  render(el: HTMLElement, options: Record<string, unknown>): string;
  remove(widgetId: string): void;
}

declare global {
  interface Window {
    turnstile?: TurnstileApi;
  }
}

const SCRIPT_SRC = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
const TIMEOUT_MS = 90_000;

let loading: Promise<TurnstileApi> | null = null;

function loadTurnstile(): Promise<TurnstileApi> {
  if (window.turnstile) return Promise.resolve(window.turnstile);
  loading ??= new Promise<TurnstileApi>((resolve, reject) => {
    const script = document.createElement("script");
    script.src = SCRIPT_SRC;
    script.async = true;
    script.defer = true;
    script.onload = () => (window.turnstile ? resolve(window.turnstile) : reject(new Error("turnstile missing")));
    script.onerror = () => reject(new Error("turnstile failed to load"));
    document.head.appendChild(script);
  }).catch((e) => {
    loading = null; // allow a retry on the next attempt
    throw e;
  });
  return loading;
}

function slot(): HTMLElement {
  let el = document.getElementById("captcha-slot");
  if (!el) {
    el = document.createElement("div");
    el.id = "captcha-slot";
    el.className = "captcha-slot";
    el.setAttribute("aria-live", "polite");
    document.body.appendChild(el);
  }
  return el;
}

/** Run the Turnstile check and resolve with its one-time token. */
export async function getCaptchaToken(siteKey: string): Promise<string> {
  let api: TurnstileApi;
  try {
    api = await loadTurnstile();
  } catch {
    throw new AuthError("The anti-bot check couldn't load. Check your connection or ad blocker, then reload.");
  }

  return new Promise<string>((resolve, reject) => {
    const host = document.createElement("div");
    slot().appendChild(host);
    let widgetId = "";
    let settled = false;

    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        if (widgetId) api.remove(widgetId);
      } catch {
        /* already gone */
      }
      host.remove();
      fn();
    };
    const fail = (msg: string) => finish(() => reject(new AuthError(msg)));
    const timer = setTimeout(() => fail("The anti-bot check timed out. Reload the page to try again."), TIMEOUT_MS);

    widgetId = api.render(host, {
      sitekey: siteKey,
      action: "anonymous-sign-in",
      appearance: "interaction-only",
      callback: (token: string) => finish(() => resolve(token)),
      "error-callback": () => fail("The anti-bot check didn't pass. Reload the page to try again."),
      "expired-callback": () => fail("The anti-bot check expired. Reload the page to try again."),
      "timeout-callback": () => fail("The anti-bot check timed out. Reload the page to try again."),
    });
  });
}

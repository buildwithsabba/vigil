# code-check rules

Generated from the rule metadata by `vigil code-check rules --format md`. Do not edit by hand.

Urgency is the default level; it is capped by confidence (medium at most 4, low at most 3). Some rules have variants with their own level.

code-check is a set of heuristics. No findings does not mean no vulnerabilities.

| Rule | Title | Confidence | Highest urgency | CWE |
|---|---|---|---|---|
| [AUTH-001](#auth-001) | API route or function without an auth check | medium | 🟧🟧🟧🟧⬜ 4 | CWE-306 |
| [AUTH-002](#auth-002) | Admin check only in browser code | medium | 🟧🟧🟧🟧⬜ 4 | CWE-602 |
| [AUTH-003](#auth-003) | Role or plan taken from user-editable metadata | high | 🟥🟥🟥🟥🟥 5 | CWE-269 |
| [AUTH-005](#auth-005) | JWT read without verifying the signature | high | 🟥🟥🟥🟥🟥 5 | CWE-347 |
| [AUTH-006](#auth-006) | Hardcoded or fallback JWT/session secret | high | 🟥🟥🟥🟥🟥 5 | CWE-798 |
| [DEP-001](#dep-001) | Known-vulnerable dependency version | high | 🟥🟥🟥🟥🟥 5 | CWE-1395 |
| [VIG-001](#vig-001) | vigil-ignore without a reason | high | 🟨🟨⬜⬜⬜ 2 |  |
| [PAY-001](#pay-001) | Payment webhook without signature verification | high | 🟥🟥🟥🟥🟥 5 | CWE-345 |
| [PAY-006](#pay-006) | Price or amount taken from the client | high | 🟥🟥🟥🟥🟥 5 | CWE-602 |
| [PAY-007](#pay-007) | Success page grants the purchase | medium | 🟧🟧🟧🟧⬜ 4 | CWE-840 |
| [SEC-001](#sec-001) | Hardcoded secret | high | 🟥🟥🟥🟥🟥 5 | CWE-798 |
| [SEC-002](#sec-002) | Secret exposed through a public env variable | high | 🟥🟥🟥🟥🟥 5 | CWE-200 |
| [SEC-003](#sec-003) | Secret file committed to git | high | 🟥🟥🟥🟥🟥 5 | CWE-538 |
| [SUPA-001](#supa-001) | Table without Row Level Security | high | 🟥🟥🟥🟥🟥 5 | CWE-284 |
| [SUPA-002](#supa-002) | RLS policy that lets everyone in | high | 🟥🟥🟥🟥🟥 5 | CWE-284 |
| [SUPA-003](#supa-003) | Supabase service_role key in browser code | high | 🟥🟥🟥🟥🟥 5 | CWE-522 |
| [XSS-001](#xss-001) | Raw HTML rendered without a sanitizer | high | 🟧🟧🟧🟧⬜ 4 | CWE-79 |
| [CORS-001](#cors-001) | CORS lets other websites read responses | high | 🟥🟥🟥🟥🟥 5 | CWE-942 |

## AUTH-001

**API route or function without an auth check** · auth · confidence medium · default urgency 4 · CWE-306 · OWASP A01:2021

This server handler writes to the database or uses an admin (service-role) client, and no authentication check was found in it, its imports, or a Next.js middleware that covers it. Anyone who finds the endpoint can call it.

**Fix:** Check the session on the server at the top of every handler, function and server action (auth(), supabase.auth.getUser(), verifyIdToken, Depends(get_current_user)), deny by default, and take the user id from the verified session, never from the request body. If you use your own helper, list it under code_check.auth_helpers in vigil.yaml.

Variants:
- `admin-client`: confidence medium, urgency 5
- `writes`: confidence medium, urgency 4
- `public-by-design`: confidence medium, urgency 3

## AUTH-002

**Admin check only in browser code** · auth · confidence medium · default urgency 4 · CWE-602 · OWASP A01:2021

Admin access is decided in code that runs in the browser (or read from localStorage), and no server-side role check (RLS policy, server route) was found in the repo. Anyone can flip the check in the browser devtools and call the same APIs.

**Fix:** Enforce roles on the server: an RLS policy or server route that reads the role from a table users cannot write (or app_metadata). Keep the UI check as a convenience only.

Variants:
- `storage`: confidence high, urgency 5 (Role or plan read from browser storage)
- `client-only`: confidence medium, urgency 4

## AUTH-003

**Role or plan taken from user-editable metadata** · auth · confidence high · default urgency 5 · CWE-269 · OWASP A01:2021

A role, plan or permission is read from user_metadata / raw_user_meta_data. Users can set that themselves (signUp options.data, auth.updateUser), so they can make themselves admin or premium.

**Fix:** Read roles and plans from app_metadata (server-only) or a roles table users cannot write. At signup, assign a fixed default role and ignore metadata.

Variants:
- `sql`: confidence high, urgency 5
- `sql-guarded`: confidence medium, urgency 3 (Role from user metadata (with an allowlist nearby))
- `server-code`: confidence high, urgency 5

## AUTH-005

**JWT read without verifying the signature** · auth · confidence high · default urgency 5 · CWE-347 · OWASP A07:2021

A JSON Web Token is decoded and trusted without checking its signature (or verification is turned off, or the "none" algorithm is allowed). Anyone can write a token that says "role: admin" and the server will believe it.

**Fix:** Verify with a pinned algorithm list, issuer and audience (jwt.verify(token, key, { algorithms: ['RS256'] }), jose jwtVerify, PyJWT jwt.decode(..., algorithms=[...])), or let your auth provider do it (supabase.auth.getUser / getClaims).

Variants:
- `decode`: confidence high, urgency 5
- `verify-off`: confidence high, urgency 5
- `manual-decode`: confidence medium, urgency 4 (JWT payload decoded by hand and trusted)

## AUTH-006

**Hardcoded or fallback JWT/session secret** · auth · confidence high · default urgency 5 · CWE-798 · OWASP A07:2021

Tokens or sessions are signed with a secret written in the code (or a fallback used when the env variable is missing). Anyone who reads the code can sign their own valid tokens.

**Fix:** Load a random 256-bit secret from the environment with no fallback (fail at startup if it is missing) and rotate it, which signs everyone out.

## DEP-001

**Known-vulnerable dependency version** · dependencies · confidence high · default urgency 5 · CWE-1395 · OWASP A06:2021

A package version in your lockfile is listed in the OSV vulnerability database. Vigil does not prove the vulnerable code is reachable from your app; KEV (exploited in the wild) and malicious-package advisories are marked.

**Fix:** Upgrade the package to the fixed version shown (for a transitive dependency, upgrade the direct dependency that pulls it in, or use overrides/resolutions), then reinstall and commit the lockfile. Remove malicious packages and rotate secrets on machines that installed them.

Variants:
- `kev-or-critical-direct`: confidence high, urgency 5
- `high-direct`: confidence high, urgency 4
- `other`: confidence high, urgency 3

## VIG-001

**vigil-ignore without a reason** · meta · confidence high · default urgency 2

An inline `vigil-ignore` comment has no reason, so it is not honoured and the original finding is still reported. A reason tells the next person why the check does not apply.

**Fix:** Write it as `vigil-ignore RULE-ID: why it does not apply here`, or fix the finding.

## PAY-001

**Payment webhook without signature verification** · payment · confidence high · default urgency 5 · CWE-345 · OWASP A08:2021

This webhook handler acts on payment events but never checks the provider's signature. Anyone who finds the URL can send a fake "payment succeeded" event and unlock paid content without paying (webhook spoofing).

**Fix:** Verify the signature on the raw request body with the endpoint secret before reading anything (Stripe: stripe.webhooks.constructEvent(rawBody, sig, secret); Lemon Squeezy / Paddle: HMAC of the raw body compared with timingSafeEqual; PayPal: verify-webhook-signature; Svix: new Webhook(secret).verify). Return 400 on failure, then re-fetch the object from the provider API before granting access. If you verify in a helper Vigil cannot see, list it under code_check.webhook_verifiers in vigil.yaml.

Variants:
- `stripe`: confidence high, urgency 5 (Stripe webhook without signature verification)
- `lemonsqueezy`: confidence high, urgency 5 (Lemon Squeezy webhook without signature verification)
- `paddle`: confidence high, urgency 5 (Paddle webhook without signature verification)
- `paypal`: confidence medium, urgency 5 (PayPal webhook without signature verification)
- `webhook-route`: confidence medium, urgency 5 (Payment webhook route without signature verification)

## PAY-006

**Price or amount taken from the client** · payment · confidence high · default urgency 5 · CWE-602 · OWASP A04:2021

The amount charged comes from the request. An attacker can change it in the browser and pay 0.01 for anything.

**Fix:** Accept only a product or price id from the client, look the price up on the server (Stripe Price ids, your database), and validate the quantity range.

Variants:
- `direct`: confidence high, urgency 5
- `destructured`: confidence medium, urgency 5

## PAY-007

**Success page grants the purchase** · payment · confidence medium · default urgency 5 · CWE-840 · OWASP A04:2021

The page or route the customer lands on after checkout writes the entitlement itself. Anyone can open /success (with any session_id) and get the plan without paying.

**Fix:** Grant access only from the verified payment webhook. The success page reads the status from your database (or retrieves the session server-side and checks payment_status === 'paid'); it never writes it.

## SEC-001

**Hardcoded secret** · secrets · confidence high · default urgency 5 · CWE-798 · OWASP A07:2021

A provider secret is written in a file in the repository. Anyone with read access to the code (a contractor, a leaked backup, a public fork, the client bundle) can use it.

**Fix:** Rotate the key at the provider first (removing it from the code is not enough: it is in git history), then load it from an environment variable or a secret manager.

Variants:
- `live`: confidence high, urgency 5
- `test`: confidence high, urgency 3 (Hardcoded test-mode secret)

## SEC-002

**Secret exposed through a public env variable** · secrets · confidence high · default urgency 5 · CWE-200 · OWASP A05:2021

A secret-looking variable uses a public prefix (NEXT_PUBLIC_, VITE_, REACT_APP_, EXPO_PUBLIC_, PUBLIC_, ...), or an LLM SDK is allowed in the browser. These values are copied into the JavaScript every visitor downloads.

**Fix:** Move the call to a server route or function, rename the variable without the public prefix, and rotate the key, since it has already shipped to browsers.

## SEC-003

**Secret file committed to git** · secrets · confidence high · default urgency 5 · CWE-538 · OWASP A05:2021

A file that normally holds secrets (.env, private key, service account JSON) is tracked by git or not covered by .gitignore.

**Fix:** git rm --cached the file, add it to .gitignore (.env* with !.env.example), and rotate every secret that was inside: it stays in git history.

Variants:
- `with-secrets`: confidence high, urgency 5
- `tracked`: confidence high, urgency 3

## SUPA-001

**Table without Row Level Security** · supabase · confidence high · default urgency 5 · CWE-284 · OWASP A01:2021

A table in an API-exposed schema never gets RLS enabled. With the public anon key (which ships in your website) anyone can read and write it through the Supabase REST API.

**Fix:** alter table <name> enable row level security; then add explicit policies tied to auth.uid() ownership or tenant membership. Tables only the server uses still need RLS (with no policies, only the service role can reach them).

Runs for: supabase.

## SUPA-002

**RLS policy that lets everyone in** · supabase · confidence high · default urgency 5 · CWE-284 · OWASP A01:2021

An RLS policy's condition is always true (or only checks that someone is logged in), so it does not protect the rows: anyone, or any logged-in user, can read or change all of them.

**Fix:** Tie the policy to ownership or membership, e.g. using (auth.uid() = user_id) and with check (auth.uid() = user_id); keep using (true) only for data that is meant to be public and read-only.

Runs for: supabase.

Variants:
- `write`: confidence high, urgency 5
- `read`: confidence high, urgency 4
- `authenticated`: confidence medium, urgency 4

## SUPA-003

**Supabase service_role key in browser code** · supabase · confidence high · default urgency 5 · CWE-522 · OWASP A01:2021

The service_role key bypasses every RLS policy. Here it is referenced from code that runs in the browser or exposed through a public env prefix, so any visitor can get full read and write access to the database.

**Fix:** Use the service_role key only in server code (Edge Functions, API routes) from a variable without a public prefix. If it ever shipped to a browser, rotate it now (Project Settings -> API -> JWT keys).

Runs for: supabase.

## XSS-001

**Raw HTML rendered without a sanitizer** · xss · confidence high · default urgency 4 · CWE-79 · OWASP A03:2021

A non-constant value is rendered as raw HTML (dangerouslySetInnerHTML, v-html, {@html}, bypassSecurityTrust*) with no sanitizer in sight. If any part of it comes from users, the database or an AI model, a script in it runs in your visitors' browsers and can steal their session.

**Fix:** Render it as text. If you really need HTML, sanitize it first with DOMPurify (DOMPurify.sanitize(html)) or render markdown with react-markdown without rehype-raw.

Variants:
- `react`: confidence high, urgency 4
- `vue`: confidence high, urgency 4
- `svelte`: confidence high, urgency 4
- `angular`: confidence high, urgency 4

## CORS-001

**CORS lets other websites read responses** · cors · confidence high · default urgency 5 · CWE-942 · OWASP A05:2021

The server echoes back whatever Origin asks (or allows every origin) while also allowing credentials, so any website a logged-in user visits can call your API as that user and read the answers.

**Fix:** Use an explicit allowlist of full origins and compare exactly; never reflect the request Origin together with Access-Control-Allow-Credentials: true. Public, token-authenticated APIs can use * without credentials.

Variants:
- `reflect-with-credentials`: confidence high, urgency 5
- `star-with-session`: confidence high, urgency 3 (CORS allows every origin on a route that uses cookies)
- `edge-function-boilerplate`: confidence high, urgency 2 (Supabase Edge Function allows every origin (FYI))

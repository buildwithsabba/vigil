# Changelog

All notable changes to Vigil are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - 2026-12-23

### Fixed

- **A folder without code is no longer reported as clean.** `vigil code-check` on an empty or wrong
  folder said "No findings ✅". It now says nothing was checked and exits with 2, writes no report
  and leaves the baseline alone. `vigil watch` reports it as a failing check; before, it marked every
  open finding of that project as resolved.
- A clean result says how many files were read, without a green tick.
- `vigil watch` and the other commands that need `vigil.yaml` say so when it is missing, instead of
  ending in a traceback. Reports and configuration are always read and written as UTF-8.
- **An alert is no longer lost when it cannot be sent.** A finding was marked as seen before its
  message left, so with no network it was never reported. Unsent alerts now go out with the next run.
- The Docker image installs `vigil-security` (the build looked for the old package name), and Compose
  can run the Telegram buttons (`--profile telegram`).

### Changed

- **code-check is much quieter on real projects.** After a run on 30 public apps: the standard CORS
  header of Supabase Edge Functions is hidden unless `--min-confidence low`; AUTH-001 recognises
  handlers that check a credential header (testing only that it exists still counts as open);
  XSS-001 looks at where the HTML comes from; SUPA rules skip tests, docs and SQL for other
  databases, report a rewritten policy once and rank reads by how private the table is; PAY-001
  accepts re-fetching the payment from the provider; AUTH-002 reports once per project.

### Added

- **Signs of life.** `vigil watch` says every 7 days that it is working, reports a check that keeps
  failing (and its recovery), a crash, and a period in which nothing was checked;
  `vigil telegram-listen` notices when `watch` has stopped. `heartbeat.ping_url` supports an outside
  monitor. On by default when Telegram or email is set; `heartbeat.every_days: 0` turns the
  periodic message off.
- **Every change checked on GitHub.** `vigil code-check setup-github` writes the workflow. On a pull
  request only new problems fail the job (`--new-since REF`); findings appear on the changed lines
  (`--format github`) and in the job summary, also on private repositories without code scanning.

- **`vigil code-check`.** Offline check of your own repository for common security mistakes: payment
  webhooks without signature verification, prices from the client, success pages that grant
  purchases, Supabase tables without RLS and always-true policies, the `service_role` key in browser
  code, hardcoded secrets and secrets behind public env prefixes, committed `.env` files, routes and
  Edge Functions without auth, browser-only admin checks, roles from user metadata, unverified JWTs,
  fallback JWT secrets, unsanitised raw HTML, permissive CORS, and locked dependencies with known
  advisories (from a local OSV index built by `vigil code-check update-db`). Markdown, JSON and
  SARIF 2.1.0 output, `--fail-on`, baseline and `--new-only`, `--staged` / `--changed`, inline
  `vigil-ignore RULE: reason`, `.vigilignore`. Findings use the urgency bar, capped by rule
  confidence. Secret values are redacted everywhere. A `code_check:` block in `vigil.yaml` makes
  `vigil watch` check configured paths, alert once per run on new findings and auto-resolve fixed
  ones (audit-logged). Includes a pre-commit hook (`vigil-code-check`) and a GitHub composite action
  (`action/code-check`). Rule list: `docs/code-check/rules.md`.

- **Urgency bar.** Every finding gets a level from 🟥🟥🟥🟥🟥 "Act today" to 🟨🟨⬜⬜⬜ "Probably fine,
  just FYI", shown under the object line of each Telegram card, in the Markdown report and in
  `vigil findings`. Rule based (no AI), from data the finding already has: source, severity,
  KEV/EPSS, the version check, lookalike vs own-domain certificate, canary trips
  (`vigil.urgency.urgency()`). Telegram cards are ordered most urgent first.
- **🆘 Send to tech.** With `notify.tech_chat_id` set (`vigil telegram-setup --tech`, saved as
  `TELEGRAM_TECH_CHAT_ID`), alerts carry "🆘 Send to tech", "✅ Done" ("✅ OK, it's ours" for FYI
  findings) and "🙈 Not relevant". Send to tech forwards the card, who sent it and short steps to the
  tech chat and sets the new status `escalated`; the tech answers with "👍 I'll handle it" or
  "✅ Resolved" and the owner is told. Owner taps are accepted only from the owner chat and tech taps
  only from the tech chat; everything is audit-logged. New options `notify.tech_name` and
  `notify.org_contact_name`. `vigil findings --status escalated`; `/open` marks escalated findings.
  Buttons on older messages keep working.

- **`vigil telegram-setup`.** Connects Telegram without looking up a chat id: checks the bot token
  with getMe (hidden input or `$TELEGRAM_BOT_TOKEN`), prints one-time deep links
  (`t.me/<bot>?start=<code>` / `?startgroup=<code>`) and binds only the chat that sends that code,
  sends a test message, writes `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` to a `.env` next to the
  config (mode 600) and points `vigil.yaml` at them. Options `--env-file`, `--no-test`, `--wait`, and
  `--any-chat` (pick from the chats that wrote to the bot). The token is never printed.
- `${VAR}` values in `vigil.yaml` are also read from a `.env` next to the config when the
  environment does not set them (the environment still wins).

### Changed

- **Telegram alerts are redesigned for phones.** HTML messages with a header (worst-severity dot,
  count, organization), one compact card per finding (plain-language title, the domain/CVE/product,
  why it matters, what to do, id, link) and a footer. All dynamic text is HTML-escaped and messages
  stay within Telegram's 4096-character limit ("+N more" for the rest). The triage buttons and their
  callback data are unchanged. The `/open` reply uses the same style. Severity dots on Telegram are
  now 🔴 critical/high, 🟠 medium, 🟡 low, ⚪ info.

## [0.2.1] - 2026-12-21

### Changed

- Project homepage is now https://thevigil.dev; README links the website and the PyPI package.

## [0.2.0] - 2026-12-21

### Changed

- The package is published on PyPI as **`vigil-security`** (the name `vigil` was taken). The command
  is still `vigil`. Version bumped to 0.2.0; a tag `v0.2.0` triggers the release workflow, which
  publishes through PyPI Trusted Publishing.

### Added

- **Finding triage.** Each finding now has a status (`open`, `resolved`, `ignored`) with a note and a
  timestamp. `vigil findings` lists findings (`--status open|resolved|ignored|all`), and
  `vigil findings resolve|ignore|reopen <id> [--note TEXT]` changes one by fingerprint or a unique
  prefix of 6 or more characters. A resolved or ignored finding stays so on later runs; only `reopen`
  brings it back. Every change goes to the hash-chained audit log as `finding.status`. Existing state
  databases are migrated in place on first use (new columns, no data removed).
- **Telegram buttons.** Alerts sent to Telegram carry "Resolved" and "Not relevant" buttons for up to
  8 findings. The new long-running `vigil telegram-listen` applies the taps, but only from the
  configured chat and only as status changes, and answers `/open` with the open findings.
- Reports show each finding's short id, so you can refer to it from the CLI.
- `kev_max_age_days` config option: only report CISA KEV entries added in the last N days
  (`0` = no limit, the default). Without version data, declaring endpoints or browsers such as
  `apple:macos` or `google:chromium` otherwise reports every historical match. Entries without a
  readable date are kept.
- Version-aware KEV matching. A product can declare `version: "<x.y.z>"` or `version: auto`. For each
  KEV match, Vigil reads the fixed versions from the NVD CVE API 2.0 and skips matches already fixed in
  that version, counting them in the report (`N KEV match(es) skipped: fixed in your version`). Still
  vulnerable matches say `You run X; NVD lists the fix in Y`. When the version is unknown, NVD has no
  usable range, or NVD cannot be reached, the match is reported as before with a note (fail safe).
- CVE.org fallback for version checks. When NVD is unreachable or has no usable range, Vigil reads the
  CVE JSON 5 record from the CVE.org API (CNA and ADP `affected` entries, matched by vendor/product or
  CPE, with `lessThan`, `lessThanOrEqual`, exact versions and `defaultStatus`). The finding detail says
  which database decided (`per NVD` or `per CVE.org`). Same cache dir (`<CVE>.cveorg.json`), same
  per-run budget, one request per second.
- `version: auto` detection on macOS, local only: Info.plist of Google Chrome, Microsoft Edge, Brave,
  Firefox and Safari, and the macOS version. Other platforms report the version as unknown.
- NVD responses are cached in `<state_dir>/nvd-cache/` for 7 days, requests follow NVD's rate limit
  (5 per 30 seconds, 50 with the optional `NVD_API_KEY`), and at most 40 CVEs are looked up per run.
- Run notes from sources appear at the end of the report and in the audit log.

### Changed

- `vigil scan` no longer sends resolved or ignored findings to the prioritisation step.
- Telegram send errors no longer include the request URL (which contains the bot token).

## [0.1.0] - 2026-12-21

First public release.

### Added

- **Scope verification.** Every action is gated on proof of ownership: a DNS TXT record or a
  `/.well-known/vigil-verify.txt` file per declared domain (`vigil scope show`, `vigil scope verify`).
  Verification is trusted for 7 days, then re-checked.
- **Passive early-warning sources** (`vigil watch`, `vigil watch --every N`), which read only public
  data and send no traffic to your systems:
  - `ct-lookalike`: lookalike domains that obtain a TLS certificate, from Certificate Transparency via
    crt.sh, with Cert Spotter as a keyless backup that also surfaces new certificates for your own
    verified names. The source fails only if both providers fail.
  - `kev-exposure`: declared products with actively exploited CVEs from the CISA KEV catalog; a match
    whose FIRST EPSS score is at or above `epss_threshold` is raised from HIGH to CRITICAL.
  - `breach-exposure`: accounts on your domains that appear in new breaches, via Have I Been Pwned.
- **Tamper-evident audit log**: a hash-chained log of every action, checked with `vigil audit`.
- **Reports and notifications**: a Markdown report on stdout and optionally saved to `report_dir`;
  Telegram and SMTP email alerts, sent only when a run finds something new.
- **Phase 3, `vigil scan`**:
  - discovery of subdomains of verified domains with subfinder (passive); new in-scope hosts are
    persisted and reported;
  - opt-in exposure assessment with nuclei (`active_scan` / `--active`, off by default), behind a hard
    scope gate that re-checks every target before any traffic and drops out-of-scope findings;
  - LLM prioritisation of findings (Claude Messages API, model configurable), falling back to a
    severity sort with no key or on error.
- **Phase 4 deception sensor**, `vigil sensor`: an HTTP honeypot serving only fake bait, canary tokens
  whose trip raises a CRITICAL finding, detection heuristics (tool fingerprints, request rate, path
  enumeration, machine-like timing) and a staged offender blocklist for a human to apply. No automatic
  blocking, no hack-back.
- **Docker image** with subfinder and nuclei bundled at pinned versions (v2.17.0 and v3.11.1) for
  reproducible builds, plus a `docker compose` setup that runs `vigil watch --every 24`.
- `vigil init` to write a starter `vigil.yaml`, `vigil sources` to list sources.
- Offline test suite (177 tests, HTTP mocked with respx), acceptable-use policy, security policy and
  contributing guide with a clean-room rule and DCO sign-off.

### Changed

- Relicensed the core from Apache-2.0 to AGPL-3.0-or-later.

[Unreleased]: https://github.com/buildwithsabba/vigil/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/buildwithsabba/vigil/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/buildwithsabba/vigil/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/buildwithsabba/vigil/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/buildwithsabba/vigil/releases/tag/v0.1.0

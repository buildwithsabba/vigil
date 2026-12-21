# Changelog

All notable changes to Vigil are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/buildwithsabba/vigil/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/buildwithsabba/vigil/releases/tag/v0.1.0

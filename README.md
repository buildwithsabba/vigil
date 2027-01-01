<div align="center">

<img src="https://raw.githubusercontent.com/buildwithsabba/vigil/main/docs/banner.svg" alt="Vigil. Know before it hits. Open-source early warning for the domains and software you own." width="100%">

<br>
<br>

**Know before it hits.** Open-source security alerts for the domains and software you have **proven you own**.

[![License](https://img.shields.io/badge/license-AGPL--3.0-4a4f57?style=flat-square&labelColor=121417)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-4a4f57?style=flat-square&labelColor=121417)](pyproject.toml)
![Status](https://img.shields.io/badge/status-v0.3%20early-ffb020?style=flat-square&labelColor=121417)
[![PyPI](https://img.shields.io/pypi/v/vigil-security?style=flat-square&labelColor=121417&color=4a4f57)](https://pypi.org/project/vigil-security/)
[![CI](https://github.com/buildwithsabba/vigil/actions/workflows/ci.yml/badge.svg)](https://github.com/buildwithsabba/vigil/actions/workflows/ci.yml)


Running the deception sensor on a Raspberry Pi? See the [Raspberry Pi sensor guide](docs/sensor-raspberry-pi.md).
![Scope](https://img.shields.io/badge/scope-defensive%20only-ffb020?style=flat-square&labelColor=121417)

**Passive by default** · **scope-verified ownership** · **tamper-evident audit log**

[Website](https://thevigil.dev) · [Why](#why) · [What it checks](#what-it-checks) · [Quickstart](#quickstart) · [Commands](#command-reference) · [Roadmap](#roadmap-and-editions)

</div>

---

<p align="center">
  <img src="https://raw.githubusercontent.com/buildwithsabba/vigil/main/docs/demo.gif" alt="Vigil demo: mint a canary token, an attacker uses it with sqlmap, the sensor raises an alert and stages the IP for your approval" width="860">
</p>
<p align="center"><sub>Real output, recorded with <a href="docs/demo/demo.tape">vhs</a>: a canary is minted, an attacker hits it, Vigil alerts and stages the IP for you to approve.</sub></p>

Vigil watches public data about the domains and software *you have proven you own*, and tells you when
something changes that usually comes before an attack: a lookalike domain gets a TLS certificate, a
product you run lands in CISA's list of actively exploited vulnerabilities, or accounts on your domain
show up in a new data breach. It runs on a laptop, a small server or in Docker, keeps its state in a
local SQLite file, and sends a Markdown report (and optionally a Telegram message) when there is
something new.

> **Status: v0.3, early, passive by default.** Out of the box Vigil only reads public data sources: it does
> not scan, probe or send traffic to anything. Phase 3 adds an opt-in active mode (`vigil scan
> --active`) that probes *only hosts you have proven you own*; Phase 4 adds an opt-in deception sensor
> (`vigil sensor`) you deploy on a host of your own. Both stay off unless you turn them on. It is
> early software: expect rough edges and false positives, and treat its output as a prompt to look, not
> as a verdict.

## Check your own code in a minute

You need Python 3.11 or newer. No account, key or configuration, and your code stays on your computer.

```bash
pip install vigil-security
cd your-app
vigil code-check .
```

It is a first filter, not an audit. It finds the obvious mistakes (a table anyone can read, a key in
browser code, a payment webhook that checks nothing) and misses most holes that depend on how your app
works: on two apps built for testing it found 7 of 26 planted holes, 5 of the 6 easy ones. [More](#code-check-your-own-code)

## Contents

- [Why](#why)
- [What it checks](#what-it-checks)
- [Code check (your own code)](#code-check-your-own-code)
- [Quickstart](#quickstart)
- [Example report](#example-report)
- [Command reference](#command-reference)
- [Triage](#triage)
- [Configuration reference](#configuration-reference)
- [Ownership verification (mandatory)](#ownership-verification-mandatory)
- [How it works](#how-it-works)
- [Development](#development)
- [Troubleshooting](#troubleshooting)
- [Roadmap and editions](#roadmap-and-editions)
- [Responsible use, security, provenance](#responsible-use-security-provenance)
- [License](#license)

## Why

Most attacks leave traces before they land. Phishing campaigns register lookalike domains and get
certificates for them days ahead. Mass exploitation follows a vulnerability being added to CISA KEV.
Credential stuffing follows a breach. Large companies pay for threat-intel feeds that watch for this;
small teams usually find out afterwards. Vigil is a small, auditable tool that watches the same free
or cheap public signals for you, restricted to assets you can prove are yours.

## What it checks

| Source | Signal | Data source | Needs a key? |
|---|---|---|---|
| `ct-lookalike` | New TLS certificates for domains that look like yours (typosquats, brand + keyword), plus a LOW notice for each new certificate issued for your own verified domains, so you can confirm it was you or your provider | [crt.sh](https://crt.sh) Certificate Transparency search (lookalikes) and [Cert Spotter](https://sslmate.com/certspotter/) (your own domains) | No |
| `kev-exposure` | Products you declared that have actively exploited CVEs, ranked by exploitation likelihood. With a declared `version`, matches already fixed in that version are skipped | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) + [FIRST EPSS](https://www.first.org/epss/), plus the [NVD CVE API](https://nvd.nist.gov/developers/vulnerabilities) (and [CVE.org](https://www.cve.org) as a fallback) for fixed versions when you declare a `version` | No (optional `NVD_API_KEY` raises the NVD rate limit) |
| `breach-exposure` | Accounts on your domains that appear in public data breaches | [Have I Been Pwned](https://haveibeenpwned.com) domain search | Yes: HIBP API key, and the domain verified in your HIBP dashboard |

A source whose settings are missing (no products declared, no HIBP key) is skipped, not failed.
Each finding is reported once; later runs only report what is new. Run `vigil sources` to list them.

## Code check (your own code)

`vigil code-check [PATH]` looks through your own repository, on your machine, for common security
mistakes that cost small companies money and data. It runs offline: the scan makes no network calls
and your code is not uploaded anywhere. It is a set of rules (regular expressions plus a few checks
written in Python), not AI.

```bash
vigil code-check .                       # Markdown report, grouped by urgency
vigil code-check . --format sarif -o vigil.sarif
vigil code-check . --fail-on 5           # exit 1 if anything is "Act today"
vigil code-check update-db               # optional: download the public OSV data for DEP-001
```

What the rules look for (full list with fixes: [docs/code-check/rules.md](docs/code-check/rules.md),
or `vigil code-check rules`):

| Area | Examples |
|---|---|
| Payments | Stripe / Lemon Squeezy / Paddle / PayPal webhooks that never verify the signature; prices taken from the request; "success" pages that grant the purchase |
| Supabase | Tables without Row Level Security, policies that let everyone in (`using (true)`), the `service_role` key in browser code |
| Secrets | Provider keys written in code, secrets behind `NEXT_PUBLIC_` / `VITE_` variables, committed `.env` files |
| Auth | API routes and Edge Functions without an auth check, admin checks only in the browser, roles read from user-editable metadata, JWTs decoded without verification, fallback JWT secrets |
| Web | `dangerouslySetInnerHTML` / `v-html` without a sanitizer, CORS that reflects any origin with credentials |
| Dependencies | Locked versions with known advisories, from a local copy of [OSV](https://osv.dev) |

Every finding has a fix, a confidence (high, medium, low) and an urgency from 🟥🟥🟥🟥🟥 "Act today" to
🟨🟨⬜⬜⬜ "FYI". Medium-confidence rules are capped at urgency 4 and low-confidence ones at 3, so a guess
never shows up as "Act today". Secret values are never printed: reports show the provider, the first
4 characters and the length.

- **Baseline:** `--update-baseline` accepts today's findings (fingerprints only, in
  `.vigil/code-check-baseline.json`, safe to commit); `--new-only` then shows only new ones.
- **Ignoring a match:** a comment `vigil-ignore PAY-006: price comes from our DB` on the line or the line
  above. An ignore without a reason is itself reported.
- **Excluding paths:** `.vigilignore` (gitignore syntax) or `code_check.exclude` in `vigil.yaml`.
- **Pre-commit:** add the `vigil-code-check` hook from this repository (checks staged files, blocks only
  urgency 5).
- **GitHub, on every change:** run `vigil code-check setup-github` in your repository once and commit
  the file it writes. From then on GitHub checks each pull request and each push to main, on its own
  machines, even when your computer is off. On a pull request only problems the change *adds* can fail
  the check (`--new-since`); on a push everything counts except your baseline. Problems show on the
  changed lines, in the job summary and, where your GitHub plan includes it, in the Security tab.
  Two things to know: a failed check blocks a merge only if you require `code-check` in the branch
  rules, and a push straight to main is checked after it lands, so set your host to wait for GitHub
  checks before it deploys.
- **Alerts:** with a `code_check:` block in `vigil.yaml`, `vigil watch` checks the listed paths, sends
  one Telegram/email summary of new findings with the usual triage buttons, and marks findings that no
  longer match as resolved (audit-logged). `vigil code-check --notify` does the same once.

Limits, stated plainly: code-check is a set of heuristics. It reads one or two levels of imports, not
your whole program, so it misses bugs that span many files and flags some code that is safe for a
reason it cannot see. It checks the patterns listed above and nothing else. **No findings does not mean
no vulnerabilities.** It complements GitHub code scanning and Dependabot rather than replacing them.

## Quickstart

### Local (Python 3.11+)

```bash
# from PyPI (the package is vigil-security, the command is vigil)
pip install vigil-security        # or: uv tool install vigil-security

# or from a clone of this repo
uv venv && source .venv/bin/activate
uv pip install .

vigil init                 # writes vigil.yaml
$EDITOR vigil.yaml         # your domains, the products you run
vigil scope show           # prints the DNS TXT record (or file) each domain needs
# ...publish the record at your DNS provider...
vigil scope verify         # checks the proof
vigil watch                # runs every source once and prints the report
```

Secrets are referenced in `vigil.yaml` as `${HIBP_API_KEY}` etc. and read from the environment.
See [`vigil.example.yaml`](vigil.example.yaml) for a commented config.

### Docker

```bash
docker build -t vigil .
mkdir data
docker run --rm -v "$PWD/data:/data" vigil init           # writes data/vigil.yaml
$EDITOR data/vigil.yaml
docker run --rm -v "$PWD/data:/data" vigil scope show
# ...publish the DNS TXT record...
docker run --rm -v "$PWD/data:/data" vigil scope verify
docker run --rm -v "$PWD/data:/data" --env-file .env vigil watch   # one run
```

To keep it running and check once a day, use Compose (`cp .env.example .env` first if you want
HIBP or Telegram):

```bash
docker compose up -d       # runs `vigil watch --every 24`
docker compose logs -f
```

Everything Vigil keeps lives in `./data`: `vigil.yaml`, the `.vigil/` state directory (SQLite: seen
findings, verified scope, audit log) and `reports/`. The container runs as the unprivileged user
`vigil` (uid 10001); on a Linux host, make `./data` writable for it (`sudo chown 10001 data`) or add
`--user "$(id -u):$(id -g)"`.

### Signs of life

Silence should mean "nothing found", not "stopped working". On the channels you already use for
alerts, Vigil also tells you:

- every 7 days, that it is working, how many checks it ran and what it could not check;
- when a check fails twice in a row, or `vigil watch` crashes, and when it works again;
- when nothing was checked for longer than expected. `vigil telegram-listen` says so while it is
  happening; otherwise the next run does.

An alert that cannot be sent (no network, Telegram down) is kept and sent by the next run.

If the whole machine is off, nothing on it can warn you. Set `heartbeat.ping_url` to an address from
an outside "dead man's switch" service: Vigil opens it after each run, sending no data, and the
service writes to you when the visits stop. For checks that do not depend on your computer, run Vigil
with Docker on a small server; add `--profile telegram` to `docker compose up -d` for the buttons.

### Phase 3: active scanning and prioritisation

`vigil scan` is the Phase 3 command. It works in three steps, each one still gated by verified scope:

1. **Discovery (passive).** It uses [subfinder](https://github.com/projectdiscovery/subfinder) to find
   subdomains of your verified domains from public OSINT. This sends no traffic to your hosts. Newly
   seen subdomains are reported as low-severity "new asset" findings so you notice surface you forgot.
2. **Exposure (active, opt-in).** If active scanning is on, it uses
   [nuclei](https://github.com/projectdiscovery/nuclei) to probe the in-scope hosts for known exposures.
   This **does** send traffic. Every target is re-checked against your verified scope *immediately
   before any request is made* (a hard gate in `scan.py`), so nuclei only ever touches hosts you have
   proven you own. It runs with `-no-interactsh`, so it makes no callbacks to a third-party
   interaction server and stays self-contained.
3. **Prioritisation (LLM, optional).** If an Anthropic API key is set, the handful of findings are
   ranked by an LLM so the one that matters surfaces first. Only the findings Vigil already holds
   (titles, severities, details) are sent: no credentials, nothing identifying you. With no key, or on
   any API error, it falls back to a plain severity sort.

```bash
vigil scan              # discovery + prioritisation; exposure only if active_scan: true
vigil scan --active     # turn nuclei on for this one run, whatever the config says
```

Active scanning is **off** unless you set `active_scan: true` in `vigil.yaml` or pass `--active`.

Both tools are external binaries (MIT, from ProjectDiscovery). They are **bundled in the Docker image**,
so `vigil scan` works there out of the box. Locally, install them yourself: `go install
github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` and `.../nuclei/v3/cmd/nuclei@latest`,
or grab a binary from the [ProjectDiscovery releases](https://github.com/projectdiscovery/nuclei/releases).
If a binary is missing, Vigil skips that step with a message and never fails. On the first active scan
nuclei downloads its templates under `$HOME`; in Docker, mount a volume at `/home/vigil` to keep them.

Set `ANTHROPIC_API_KEY` (see [`.env.example`](.env.example)) to enable prioritisation.

### Phase 4: deception sensor

`vigil sensor` runs a small HTTP **decoy server** (a honeypot) that you expose on a host, VM or
Raspberry Pi. Everything it serves is bait: endpoints and files no legitimate user or crawler should
ever touch, seeded with **canary tokens**: unique, unguessable strings planted in a fake credentials
file, a decoy config or a URL like `/canary/<token>`. Because nothing real points at any of it, an
interaction is already a strong signal: someone is poking where they shouldn't be.

Each request becomes a `HitEvent`, which the detector classifies into a `Verdict` (how suspicious, how
confidently, with labels like a scanner fingerprint or a burst rate). A canary token seen in the request path or
body is matched to its id and tags the hit as a confirmed canary trip. Every decoy hit becomes a
`deception` finding whose severity follows the detector's confidence: **CRITICAL** at 0.8 or above
(a triggered canary or a known scanner fingerprint always reaches this), **HIGH** from 0.5, otherwise
**MEDIUM**. Findings go into the *same* report and alert pipeline as the passive sources, so a trip reaches you through the Markdown report, Telegram and email exactly like a KEV or
lookalike-domain finding, with no separate console to watch.

Response is **human-approved, never automatic**. The sensor produces an offender blocklist (the IPs
that touched the decoys) and alerts you; it **never auto-blocks, retaliates or "hacks back"**. You
decide what, if anything, to do with the list in your own network.

This is early and deliberately narrow: a decoy only helps against an attacker who actually interacts
with it, so it catches lateral movement, credential-hunting and reconnaissance, not an attack that
never reaches the sensor. It is one more early-warning signal, not a shield: Vigil makes no claim to
block or prevent attacks, and offers no guarantee of complete protection. Network sniffing
(Suricata/Zeek) and any inline blocking are **deferred to Phase 4b** and not part of this slice.

## Example report

`vigil watch` prints Markdown to the terminal, writes a copy under `reports/` if `report_dir` is set,
and sends an alert to Telegram if configured (see [Telegram](#telegram)). A run with findings looks
like this:

```markdown
# Vigil · my-company · 2026-12-20

Checked: example.com

**2 new signal(s)**

🔴 **CVE-2024-21412 exploited in the wild: Microsoft Windows SmartScreen**  (critical, kev-exposure, id 3f9a1c2e)
   🟥🟥🟥🟥🟥 Act today
   CVE-2024-21412 affects Microsoft Windows, which you declared you run as microsoft:windows.
   CISA lists it as a Known Exploited Vulnerability (added 2024-02-13). It is known to be used in
   ransomware campaigns. EPSS 94.0% chance of exploitation in the next 30 days (percentile 99%).
   Required action: Apply mitigations per vendor instructions. If you run an affected version, patch
   or mitigate first, then check logs for signs of compromise.
   https://nvd.nist.gov/vuln/detail/CVE-2024-21412

🟠 **Lookalike domain: example-login.com**  (high, ct-lookalike, id b07d55e1)
   🟥🟥🟥🟥🟥 Act today
   A certificate was just issued for example-login.com, which imitates example.com and contains a
   phishing keyword. This often precedes a phishing campaign. Monitor it, report it to the registrar
   and CA abuse contacts, warn your helpdesk, and consider a takedown or UDRP complaint.
   https://crt.sh/?q=example-login.com

_Mark one handled with `vigil findings resolve <id>` or `vigil findings ignore <id>`._
```

When nothing changed since the last run, the report ends with `Nothing new since the last run. ✅`, and
Telegram is left alone so you are only pinged when there is something to look at.

## Telegram

**Set up in 2 minutes:**

```bash
vigil telegram-setup -c vigil.yaml
```

1. It tells you to open @BotFather in Telegram, send `/newbot` and copy the token. Only you can do
   this step, from your own Telegram account. Paste the token (input is hidden, or set
   `TELEGRAM_BOT_TOKEN`); Vigil checks it with Telegram and shows the bot's @username.
2. It prints two one-time links, `https://t.me/<bot>?start=<code>` (alerts to you) and
   `https://t.me/<bot>?startgroup=<code>` (alerts to a group, for example the office one), plus a QR
   code if the optional `qrcode` package is installed. Open one and press Start. Vigil connects
   **only** the chat that sends that random code, so nobody else who writes to the bot can end up
   receiving your alerts. No chat id to look up.
3. It sends a test message ("✅ Vigil is connected...") and saves `TELEGRAM_BOT_TOKEN` and
   `TELEGRAM_CHAT_ID` to a `.env` next to the config (created if missing, mode 600, other lines kept),
   and points `notify.telegram_bot_token` / `notify.telegram_chat_id` in `vigil.yaml` at
   `${TELEGRAM_BOT_TOKEN}` / `${TELEGRAM_CHAT_ID}`. The token is never printed.

Options: `--env-file PATH` (where to save), `--no-test` (skip the test message), `--wait SECONDS`
(default 120), and `--any-chat`, a fallback without the link that lets you pick from the chats that
wrote to the bot. Vigil reads a `.env` next to `vigil.yaml` for `${VAR}` values the environment does
not set, so nothing else is needed. Stop `vigil telegram-listen` while you run setup (Telegram allows
one reader per bot).

**What an alert looks like.** One message per run with something new, written for a phone: a
header with the severity dot of the worst finding (🔴 critical/high, 🟠 medium, 🟡 low, ⚪ info), the
number of new signals and your organization, then one short card per finding: a plain-language title
("Lookalike domain got a certificate"), the domain, CVE or product, an urgency bar, one line on why
it matters, one on what to do, the id and a link. Up to 8 cards (each with its triage buttons) fit in
a message, most urgent first; the rest are summarised as "+N more". The full detail stays in the
Markdown report. Runs with nothing new send nothing.

**The urgency bar** tells you when to look, so you do not have to judge how relevant a finding is:

| Bar | Meaning | When Vigil shows it |
|---|---|---|
| 🟥🟥🟥🟥🟥 | Act today | A canary token was used or a decoy saw a known attack tool; an exploited CVE (KEV) that the version check says affects the version you run, or that is used by ransomware, new in KEV or above your EPSS threshold; a lookalike domain that is a typo of yours or carries phishing words; passwords in a recent breach. |
| 🟧🟧🟧🟧⬜ | Check this week | Other exploited CVEs in software you run (version unknown); a lookalike that only contains your brand; passwords in an older breach; other decoy hits rated high. |
| 🟨🟨🟨⬜⬜ | Look when you can | A new subdomain in scope; a breach without passwords; medium findings. |
| 🟨🟨⬜⬜⬜ | Probably fine, just FYI | A new certificate for one of your own names (usually a renewal); low and info findings. |

It is rule based (no AI) and uses only what the finding already carries: source, severity, KEV/EPSS,
the version check, lookalike vs your own certificate, canary trips. The same bar is in the Markdown
report and in `vigil findings`. The rules live in one function, `vigil.urgency.urgency()`.

**Not sure what an alert means? Tap 🆘 Send to tech.** If you have someone who fixes things for you,
connect their Telegram once:

```bash
vigil telegram-setup --tech -c vigil.yaml
```

It is the same one-time-link flow, but you send the link to your tech (or they scan the QR code) and
they press Start on their own phone; their chat id is saved as `TELEGRAM_TECH_CHAT_ID` and
`notify.tech_chat_id` points at it. For customers of the Setup service, the tech is the person who
installed Vigil for you. From then on every card has three buttons: **🆘 Send to tech**, **✅ Done**
(**✅ OK, it's ours** on FYI findings) and **🙈 Not relevant**.

- Tapping **🆘 Send to tech** forwards the card to your tech, headed "🆘 *your organization* asked for
  help" and "Sent by *your first name* at HH:MM", with short concrete steps and the full detail. The
  finding becomes `escalated` (`vigil findings --status escalated`), and you see "Sent to *tech*".
- Your tech has two buttons: **👍 I'll handle it** (you get "✅ *tech* is on it: ...") and
  **✅ Resolved** (the finding is resolved and you get "✅ Fixed by *tech*: ...").
- `/open` lists escalated findings too, marked 🆘.

Every step is in the audit log. Owner buttons work only from your chat and the tech's buttons only from
the tech's chat; taps from anywhere else are ignored. Without `notify.tech_chat_id` the alerts keep the
two buttons they had before. Set `notify.tech_name` to show a name ("Marco") instead of "your tech".

## Command reference

| Command | What it does |
|---|---|
| `vigil init` | Write a starter `vigil.yaml` (refuses to overwrite an existing one). |
| `vigil scope show` | Print the proof (DNS TXT or well-known file) each declared domain needs, and its status. |
| `vigil scope verify` | Check the proof for every declared domain now. Exits non-zero if any fails. |
| `vigil sources` | List the available early-warning sources. |
| `vigil watch` | Run every enabled source over the verified scope and report what is new. |
| `vigil watch --every N` | Same, then repeat every `N` hours (used by the Docker image, default 24). |
| `vigil scan` | Phase 3: discover subdomains in scope (subfinder, passive), assess exposure if `active_scan` is on (nuclei, active), and prioritise the findings. |
| `vigil scan --active` | Same, but turn active exposure scanning on for this one run; only in-scope hosts are probed. |
| `vigil sensor` | Phase 4: run the HTTP decoy server (honeypot + canary tokens); decoy hits become `deception` findings (CRITICAL for canary trips and known scanners, HIGH or MEDIUM otherwise) in the normal report/alert pipeline. Never blocks on its own. |
| `vigil findings` | List open findings with their id (short fingerprint), urgency bar, severity, status and title. `--status escalated\|resolved\|ignored\|all` shows the others. |
| `vigil findings resolve <id>` | Mark a finding as resolved (you fixed it). `--note TEXT` records why. |
| `vigil findings ignore <id>` | Mark a finding as not relevant (it does not concern you). `--note TEXT` records why. |
| `vigil findings reopen <id>` | Put a resolved or ignored finding back to open. |
| `vigil telegram-setup` | Connect Telegram: check the bot token, bind the chat that opens a one-time link, save token and chat id to `.env`. `--tech` binds your tech's chat for the 🆘 Send to tech button instead. See [Telegram](#telegram). |
| `vigil telegram-listen` | Long-running: apply taps on the Telegram alert buttons (yours and your tech's), and answer `/open` in the configured chat. See [Triage](#triage). |
| `vigil audit` | Verify the hash-chained audit log has not been edited. |
| `vigil code-check [PATH]` | Check your own code for common security mistakes, offline. `--format md\|json\|sarif`, `--output`, `--min-confidence`, `--fail-on`, `--baseline`, `--update-baseline`, `--new-only`, `--staged`, `--changed REF`, `--rules`, `--notify`. Exit 0 ok, 1 findings at or above `--fail-on`, 2 error. See [Code check](#code-check-your-own-code). |
| `vigil code-check rules` | List the rules (`--stack supabase`, `--format md`). |
| `vigil code-check update-db` | Download the public OSV advisories (and CISA KEV) into a local index for DEP-001. The only code-check command that uses the network. |

Global options: `--config / -c PATH` (or `VIGIL_CONFIG`) points at the config file; `VIGIL_STATE_DIR`
overrides where state is kept (default `.vigil`).

## Triage

Not every alert needs work. A KEV entry for software you have already patched, or for a version you
do not run, would otherwise stay on your list forever. Every finding has a status:

- `open`: new, still to look at (the default).
- `resolved`: you fixed it.
- `ignored`: it does not concern you ("not relevant").
- `escalated`: you sent it to your tech from Telegram ("🆘 Send to tech"); it stays on `/open`.

The id is the first 8 characters of the finding's fingerprint, shown in the report, in
`vigil findings` and on the Telegram buttons. Any unique prefix of 6 or more characters works:

```bash
vigil findings                                   # what is still open
vigil findings ignore 3f9a1c2e --note "we run a patched version"
vigil findings resolve b07d55e1
vigil findings --status all                      # everything, with its status
vigil findings reopen 3f9a1c2e                   # changed your mind
```

A status sticks: when a source reports the same fact again on a later run, a resolved or ignored
finding stays that way and is not alerted again. Only `reopen` puts it back. Every change is written
to the hash-chained audit log (action `finding.status`, with the old and new status, the channel and
the note), so `vigil audit` covers triage too.

**From Telegram.** Alerts sent to Telegram carry two buttons per finding, "✅ Resolved" and
"🙈 Not relevant" (three with a tech chat: "🆘 Send to tech", "✅ Done", "🙈 Not relevant", see
[Telegram](#telegram)), for up to 8 findings per message (manage the rest with `vigil findings`). For
the buttons to do something, run the listener next to your scheduled `vigil watch`:

```bash
vigil telegram-listen -c vigil.yaml
```

It long-polls the Telegram Bot API (no inbound port, no webhook) and keeps its position in
`<state dir>/telegram.offset`. It acts only on button taps coming from the configured
`telegram_chat_id` (and, for the tech's two buttons, from `tech_chat_id`), checks the button data
against a strict pattern, and the only things a tap can do are change a finding's status, forward the
finding to the tech chat and tell you what the tech did; anything else is logged and ignored. After a tap the button row shows
the new status with a "Reopen" button. Sending `/open` in the same chat replies with the open
findings. The bot token never appears in its logs. Use a bot that no other program polls: Telegram
allows one `getUpdates` consumer per bot.

## Configuration reference

`vigil.yaml` (see [`vigil.example.yaml`](vigil.example.yaml) for the commented version):

<details>
<summary><b>All configuration keys</b> &nbsp;·&nbsp; identity, sources, Phase 3 scan, notifications, state &nbsp;·&nbsp; click to expand</summary>

<br>

| Key | Type | Meaning |
|---|---|---|
| `organization` | string | Name shown at the top of the report. |
| `domains` | list | The domains you own. **Required.** Each must pass ownership verification before it is checked. |
| `products` | list of `{vendor, product, version}` | Software you run, matched against CISA KEV. Vendor must match; product matches as a substring. `version` is optional, see [Version-aware KEV matching](#version-aware-kev-matching). |
| `products[].version` | string or `auto` | The version you run (quote it: `"14.10"`, not `14.10`), or `auto` to read it from the machine Vigil runs on. Empty = unknown: every match is reported, as without this key. |
| `heartbeat.every_days` | number | A "still working" message every N days (default 7, 0 = never). |
| `heartbeat.expect_hours` | number | How often you schedule `vigil watch` (default 24); used to notice missed runs. |
| `heartbeat.ping_url` | https URL or `${VAR}` | Opened after each run, for an outside monitor. No data is sent. |
| `keywords` | list | Brand words used to find lookalike domains. Defaults to the first label of each domain. |
| `epss_threshold` | float 0–1 | Every KEV match is at least HIGH. It is raised to CRITICAL when its EPSS is at or above this, when it is known to be used in ransomware, or when CISA added it in the last 30 days. |
| `kev_max_age_days` | int ≥ 0 | Only report KEV entries added in the last N days. `0` (default) = no limit. For products without a `version`, Vigil cannot tell a patched match from a live one, so for endpoints and browsers use e.g. `30` to hear about new exploited bugs instead of the whole archive. |
| `hibp_api_key` | string | Have I Been Pwned key for `breach-exposure`. Empty ⇒ source skipped. Use `${HIBP_API_KEY}`. |
| `active_scan` | bool | Phase 3: allow `vigil scan` to run nuclei (active, sends traffic) against in-scope hosts. Default `false`; `vigil scan --active` overrides it for one run. |
| `prioritize.api_key` | string | Anthropic key for LLM prioritisation of scan findings. Use `${ANTHROPIC_API_KEY}`. Present ⇒ enabled; empty ⇒ severity sort. |
| `prioritize.model` | string | Claude model id. Default `claude-sonnet-5-5`; `claude-haiku-5-5` is cheaper, `claude-opus-5-5` strongest. |
| `prioritize.top_n` | int | How many findings the model is asked to rank. Default `5`. |
| `notify.report_dir` | string | Directory to save each report as a Markdown file. Empty ⇒ stdout only. |
| `notify.telegram_bot_token` | string | Telegram bot token; with the chat id, sends an alert when there is news. `vigil telegram-setup` fills it in. |
| `notify.telegram_chat_id` | string | Telegram chat id to send to. |
| `notify.tech_chat_id` | string | Chat of your tech, for the 🆘 Send to tech button. Use `${TELEGRAM_TECH_CHAT_ID}`; `vigil telegram-setup --tech` fills it in. Empty ⇒ no button. |
| `notify.tech_name` | string | How the tech is named in buttons and messages ("Sent to Marco"). Default `your tech`. |
| `notify.org_contact_name` | string | Name shown to the tech as the sender when Telegram gives no first name. Optional. |
| `notify.smtp_host` / `smtp_port` | string / int | SMTP server for email alerts (e.g. `smtp.gmail.com` / `587`). |
| `notify.smtp_user` / `smtp_password` | string | SMTP login. For Gmail use a Google App Password. Use `${SMTP_USER}` / `${SMTP_PASSWORD}`. |
| `notify.smtp_starttls` | bool | Use STARTTLS (default true). |
| `notify.email_from` / `email_to` | string | Sender and recipient(s, comma-separated). Email is sent only on news, and only when host + from + to are all set. |
| `state_dir` | string | Where to keep SQLite state. Overridden by `VIGIL_STATE_DIR`. |

Any `${VAR}` value is read from the environment, so secrets stay out of the file.

Environment variables: `VIGIL_STATE_DIR` (see `state_dir`), `NVD_API_KEY` (optional, see below).

</details>

### Version-aware KEV matching

A KEV entry says a product has an exploited bug, not which of your installs has it. Without a version,
Vigil reports every match, including bugs fixed years ago. Add a `version` to a product and Vigil checks
each match against the fixed versions that NVD lists for that CVE. When NVD is unreachable or has no
usable range yet, Vigil reads the CVE.org record instead (the vendor's own `affected` data, plus CISA's
additions):

```yaml
products:
  - {vendor: google, product: chromium, version: auto}       # read from this Mac
  - {vendor: apple, product: macos, version: auto}
  - {vendor: fortinet, product: fortios, version: "7.4.3"}   # a server you declare by hand
```

- **Fixed in your version**: the match is skipped. The report says how many, for example
  `kev-exposure: 2 KEV match(es) skipped: fixed in your version (...)`.
- **Still vulnerable**: reported as before, and the detail says `You run X; fixed in Y (per NVD)` or
  `(per CVE.org)`, naming the database that decided.
- **Cannot be checked** (neither NVD nor CVE.org has a usable version range, both are unreachable, or the
  version cannot be compared with certainty): reported as before, and the detail says the version could
  not be checked. Vigil fails
  safe: when in doubt, you get the alert.

`version: auto` reads the installed version locally and never over the network. On macOS it reads the
app's `Info.plist` for Google Chrome (`google:chromium` or `google:chrome`), Microsoft Edge, Brave,
Firefox and Safari, and the system version for `apple:macos`. It only looks in `/Applications` and
`~/Applications`, and never scans the disk. On Linux and Windows, or when the app is not found, the
version is unknown and the match is reported with a note saying so. `auto` describes the machine Vigil
runs on, so in Docker or on a server, declare the version by hand.

Lookups go to `services.nvd.nist.gov` and, as a fallback, `cveawg.mitre.org` (the CVE.org API), with
only the CVE id. Responses are cached in `<state_dir>/nvd-cache/` for 7 days (`<CVE>.json` for NVD,
`<CVE>.cveorg.json` for CVE.org), requests are paced (NVD: 5 per 30 seconds without a key; CVE.org: one
per second), and at most 40 lookups are made per run across both; the rest are reported without a check and picked up by later
runs. A free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) in `NVD_API_KEY` raises
the limit to 50 per 30 seconds.

## Ownership verification (mandatory)

Vigil will not look at a domain until you prove you control it. `vigil scope show` gives each domain
a random token; publish **either**:

- a DNS TXT record: `_vigil.<domain>` with value `vigil-verify=<token>`, or
- a file at `https://<domain>/.well-known/vigil-verify.txt` containing `<token>`.

`vigil scope verify` checks the proof. Verification is trusted for 7 days and then re-checked
automatically, so a domain that changes hands drops out of scope on its own. Only verified domains are
passed to the sources, and the runner drops any finding about an asset outside that scope as a second
line of defence. Every verification, blocked action and source run is written to a hash-chained audit
log; `vigil audit` checks it has not been edited.

Why it's mandatory: the same signals that warn a defender can help an attacker pick a target. Tying
every check to proof of control keeps Vigil a tool for watching your own house, and it is the
foundation later phases (which will do active checks) depend on. Products are declared, not verified,
because KEV matching only compares your list against a public catalogue and touches no system. When a
product has a `version`, Vigil asks the public NVD API (or CVE.org) about the matching CVE ids only; your version,
product list and domains are never sent anywhere.

## How it works

```mermaid
flowchart TD
    Y["vigil.yaml"] --> C["Config"]
    C --> SG{{"ScopeGuard<br/>gates everything"}}
    SG -->|"verified domains only<br/>(DNS TXT / .well-known proof)"| RUN["Runner"]

    subgraph SRC[" Passive sources · read public data only "]
        direction LR
        CT["ct-lookalike<br/>crt.sh"]
        KEV["kev-exposure<br/>CISA KEV + EPSS"]
        BR["breach-exposure<br/>Have I Been Pwned"]
    end

    RUN --> CT & KEV & BR
    SENSOR["vigil sensor · Phase 4<br/>deception: honeypot + canaries"]

    CT --> NEW["New findings<br/>(deduped, reported once)"]
    KEV --> NEW
    BR --> NEW
    SENSOR -.->|"opt-in · decoy hits"| NEW

    SG -.-> AUDIT[("Audit log<br/>hash chain")]
    NEW --> STATE[("State · SQLite<br/>seen findings · verified scope")]
    NEW --> REP["Report · Markdown"]
    REP --> NOT["Notify<br/>stdout · file · Telegram · email"]

    classDef gate fill:#16191e,stroke:#ffb020,stroke-width:2px,color:#e7e9ed;
    classDef node fill:#101216,stroke:#30363d,color:#e7e9ed;
    classDef store fill:#101216,stroke:#5c626b,color:#969ba4;
    classDef crit fill:#16191e,stroke:#ff5555,stroke-width:2px,color:#e7e9ed;
    class SG gate;
    class SENSOR crit;
    class STATE,AUDIT store;
    class Y,C,RUN,CT,KEV,BR,NEW,REP,NOT node;
```

- **ScopeGuard** gates everything; nothing reaches a source for an unverified domain.
- **State** is a local SQLite file: which findings have been seen (so you are told once), which domains
  are verified, and a tamper-evident audit log.
- A **Source** is passive by contract: it reads public data and returns `Finding`s. One failing feed is
  recorded and the others still run.
- Adding a source: implement the `Source` protocol in `src/vigil/sources/`, register it in
  `sources/__init__.py`, keep it passive, and make each finding's `asset` a domain in scope (or a
  declared `vendor:product`). See [docs/architecture.md](https://github.com/buildwithsabba/vigil/blob/main/docs/architecture.md).

## Development

```bash
uv venv && uv pip install -e '.[dev]'
.venv/bin/pytest            # 520 tests, all offline (HTTP mocked with respx)
```

The test suite makes no network calls, so it is safe to run in CI. The project layout, the `Source`
contract and the planned multi-agent design for later phases are documented in
[docs/architecture.md](https://github.com/buildwithsabba/vigil/blob/main/docs/architecture.md).

## Troubleshooting

<details>
<summary><b>Common issues</b> &nbsp;·&nbsp; DNS propagation, HIBP 401/403, crt.sh flakiness, Docker permissions, noisy findings &nbsp;·&nbsp; click to expand</summary>

<br>

- **`scope verify` fails right after adding the DNS record.** DNS changes take time to propagate; wait
  and retry. Check with `dig TXT _vigil.<domain>`.
- **`breach-exposure` returns a 401/403 error.** The HIBP key is missing or the domain is not verified
  in your Have I Been Pwned dashboard. Domain search only works for domains HIBP has confirmed you own.
- **`ct-lookalike` sometimes reports nothing or an error.** crt.sh is public and occasionally returns
  502/404; Vigil tolerates this and simply has nothing to report that run. The source only errors when
  both crt.sh and Cert Spotter fail.
- **Docker on Linux can't write to `./data`.** The container runs as uid 10001. `sudo chown 10001 data`
  or run with `--user "$(id -u):$(id -g)"`.
- **KEV alerts for bugs your version already fixes.** Add `version` (or `version: auto` on a Mac) to
  the product; see [Version-aware KEV matching](#version-aware-kev-matching). A detail that says the
  version could not be checked means neither NVD nor CVE.org had usable data, so Vigil reported it rather than risk
  missing a live one.
- **Lots of lookalike findings.** Lower the noise by setting precise `keywords`, or treat MEDIUM
  findings as "glance" and HIGH as "act".

</details>

## Roadmap and editions

Planned in four phases; each is useful on its own:

1. **Scope verification**: prove ownership before anything runs (done).
2. **Passive early warning**: certificate transparency, KEV/EPSS, breach data, reports and alerts
   (done).
3. **Discovery and exposure assessment**: asset discovery and safe checks with tools like subfinder
   and nuclei, strictly limited to verified scope; LLM-assisted prioritisation, remediation guidance
   and validation that a fix worked (**partially shipped**: `vigil scan` does discovery, exposure and
   prioritisation today; remediation and validation are still to come).
4. **Deception sensor**: a host on your network (a mini PC or Raspberry Pi) running honeypot decoys and
   canary tokens, with heuristic detection of scanner/automated traffic, feeding confidence-scored findings into
   the same alerts and staging a human-approved offender blocklist (**partially shipped**: `vigil sensor`
   runs the honeypot, canaries and detection today). Still to come as **Phase 4b**: network sniffing
   (Suricata/Zeek), optional inline blocking, and recognising specific autonomous AI attack frameworks
   (research agents such as Stanford's ARTEMIS, offensive frameworks such as HexStrike-AI or Villager).

Phase 4b and parts of Phase 3 (remediation, validation) are still to come. Vigil will never
"hack back": responses stay inside your own environment, and active checks only ever touch hosts you
have proven you own. See [docs/architecture.md](https://github.com/buildwithsabba/vigil/blob/main/docs/architecture.md) for the agent layout.

The intended shape is **open core**: this Community edition (everything in this repo, AGPL-3.0) stays
free and self-hostable, and a later Sensor/Pro edition packages the phase-4 appliance with managed
hosting, a multi-tenant dashboard and support. The AGPL means anyone who offers Vigil as a network
service must publish their changes; as the copyright holder we can also grant commercial licences to
those who prefer not to. Hardening such as anti-tamper and reverse-engineering resistance belongs to
that shipped appliance, not to this open source core.

## Responsible use, security, provenance

- [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md): defensive use on assets you own or are authorised to assess.
- [SECURITY.md](SECURITY.md): how to report a vulnerability in Vigil.
- [CONTRIBUTING.md](CONTRIBUTING.md): including the clean-room rule.
- [docs/design-provenance.md](https://github.com/buildwithsabba/vigil/blob/main/docs/design-provenance.md): what public sources the design draws on.
- [docs/architecture.md](https://github.com/buildwithsabba/vigil/blob/main/docs/architecture.md): components, data flow, how to add a source.

## License

GNU Affero General Public License v3.0 or later (AGPL-3.0). See [LICENSE](LICENSE) and [NOTICE](NOTICE).
For a commercial licence (to use Vigil in a closed-source or hosted product without the AGPL's
source-publication obligations), contact the maintainer.

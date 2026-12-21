<div align="center">

<img src="docs/banner.svg" alt="Vigil. Know before it hits. Open-source early warning for the domains and software you own." width="100%">

<br>
<br>

**Know before it hits.** Open-source security alerts for the domains and software you have **proven you own**.

[![License](https://img.shields.io/badge/license-AGPL--3.0-4a4f57?style=flat-square&labelColor=121417)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-4a4f57?style=flat-square&labelColor=121417)](pyproject.toml)
![Status](https://img.shields.io/badge/status-v0.1%20early-ffb020?style=flat-square&labelColor=121417)
[![CI](https://github.com/buildwithsabba/vigil/actions/workflows/ci.yml/badge.svg)](https://github.com/buildwithsabba/vigil/actions/workflows/ci.yml)
![Scope](https://img.shields.io/badge/scope-defensive%20only-ffb020?style=flat-square&labelColor=121417)

**Passive by default** · **scope-verified ownership** · **tamper-evident audit log**

[Why](#why) · [What it checks](#what-it-checks) · [Quickstart](#quickstart) · [Commands](#command-reference) · [Roadmap](#roadmap-and-editions)

</div>

---

<p align="center">
  <img src="docs/demo.gif" alt="Vigil demo: mint a canary token, an attacker uses it with sqlmap, the sensor raises an alert and stages the IP for your approval" width="860">
</p>
<p align="center"><sub>Real output, recorded with <a href="docs/demo/demo.tape">vhs</a>: a canary is minted, an attacker hits it, Vigil alerts and stages the IP for you to approve.</sub></p>

Vigil watches public data about the domains and software *you have proven you own*, and tells you when
something changes that usually comes before an attack: a lookalike domain gets a TLS certificate, a
product you run lands in CISA's list of actively exploited vulnerabilities, or accounts on your domain
show up in a new data breach. It runs on a laptop, a small server or in Docker, keeps its state in a
local SQLite file, and sends a Markdown report (and optionally a Telegram message) when there is
something new.

> **Status: v0.1, passive by default.** Out of the box Vigil only reads public data sources: it does
> not scan, probe or send traffic to anything. Phase 3 adds an opt-in active mode (`vigil scan
> --active`) that probes *only hosts you have proven you own*; Phase 4 adds an opt-in deception sensor
> (`vigil sensor`) you deploy on a host of your own. Both stay off unless you turn them on. It is
> early software: expect rough edges and false positives, and treat its output as a prompt to look, not
> as a verdict.

## Contents

- [Why](#why)
- [What it checks](#what-it-checks)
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
| `kev-exposure` | Products you declared that have actively exploited CVEs, ranked by exploitation likelihood | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) + [FIRST EPSS](https://www.first.org/epss/) | No |
| `breach-exposure` | Accounts on your domains that appear in public data breaches | [Have I Been Pwned](https://haveibeenpwned.com) domain search | Yes: HIBP API key, and the domain verified in your HIBP dashboard |

A source whose settings are missing (no products declared, no HIBP key) is skipped, not failed.
Each finding is reported once; later runs only report what is new. Run `vigil sources` to list them.

## Quickstart

### Local (Python 3.11+)

```bash
# with uv
uv venv && source .venv/bin/activate
uv pip install .
# or with pip
python -m venv .venv && source .venv/bin/activate
pip install .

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
and sends it to Telegram if configured. A run with findings looks like this:

```markdown
# Vigil · my-company · 2026-12-20

Checked: example.com

**2 new signal(s)**

🔴 **CVE-2024-21412 exploited in the wild: Microsoft Windows SmartScreen**  (critical, kev-exposure, id 3f9a1c2e)
   CVE-2024-21412 affects Microsoft Windows, which you declared you run as microsoft:windows.
   CISA lists it as a Known Exploited Vulnerability (added 2024-02-13). It is known to be used in
   ransomware campaigns. EPSS 94.0% chance of exploitation in the next 30 days (percentile 99%).
   Required action: Apply mitigations per vendor instructions. If you run an affected version, patch
   or mitigate first, then check logs for signs of compromise.
   https://nvd.nist.gov/vuln/detail/CVE-2024-21412

🟠 **Lookalike domain: example-login.com**  (high, ct-lookalike, id b07d55e1)
   A certificate was just issued for example-login.com, which imitates example.com and contains a
   phishing keyword. This often precedes a phishing campaign. Monitor it, report it to the registrar
   and CA abuse contacts, warn your helpdesk, and consider a takedown or UDRP complaint.
   https://crt.sh/?q=example-login.com

_Mark one handled with `vigil findings resolve <id>` or `vigil findings ignore <id>`._
```

When nothing changed since the last run, the report ends with `Nothing new since the last run. ✅`, and
Telegram is left alone so you are only pinged when there is something to look at.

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
| `vigil findings` | List open findings with their id (short fingerprint), severity, status and title. `--status resolved\|ignored\|all` shows the others. |
| `vigil findings resolve <id>` | Mark a finding as resolved (you fixed it). `--note TEXT` records why. |
| `vigil findings ignore <id>` | Mark a finding as not relevant (it does not concern you). `--note TEXT` records why. |
| `vigil findings reopen <id>` | Put a resolved or ignored finding back to open. |
| `vigil telegram-listen` | Long-running: apply taps on the Telegram alert buttons, and answer `/open` in the configured chat. See [Triage](#triage). |
| `vigil audit` | Verify the hash-chained audit log has not been edited. |

Global options: `--config / -c PATH` (or `VIGIL_CONFIG`) points at the config file; `VIGIL_STATE_DIR`
overrides where state is kept (default `.vigil`).

## Triage

Not every alert needs work. A KEV entry for software you have already patched, or for a version you
do not run, would otherwise stay on your list forever. Every finding has a status:

- `open`: new, still to look at (the default).
- `resolved`: you fixed it.
- `ignored`: it does not concern you ("not relevant").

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
"🙈 Not relevant", for up to 8 findings per message (manage the rest with `vigil findings`). For the
buttons to do something, run the listener next to your scheduled `vigil watch`:

```bash
vigil telegram-listen -c vigil.yaml
```

It long-polls the Telegram Bot API (no inbound port, no webhook) and keeps its position in
`<state dir>/telegram.offset`. It acts only on button taps coming from the configured
`telegram_chat_id`, checks the button data against a strict pattern, and the only thing a tap can do
is change a finding's status; anything else is logged and ignored. After a tap the button row shows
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
| `products` | list of `{vendor, product}` | Software you run, matched against CISA KEV. Vendor must match; product matches as a substring. |
| `keywords` | list | Brand words used to find lookalike domains. Defaults to the first label of each domain. |
| `epss_threshold` | float 0–1 | Every KEV match is at least HIGH. It is raised to CRITICAL when its EPSS is at or above this, when it is known to be used in ransomware, or when CISA added it in the last 30 days. |
| `kev_max_age_days` | int ≥ 0 | Only report KEV entries added in the last N days. `0` (default) = no limit. Vigil does not know your versions, so for endpoints and browsers use e.g. `30` to hear about new exploited bugs instead of the whole archive. |
| `hibp_api_key` | string | Have I Been Pwned key for `breach-exposure`. Empty ⇒ source skipped. Use `${HIBP_API_KEY}`. |
| `active_scan` | bool | Phase 3: allow `vigil scan` to run nuclei (active, sends traffic) against in-scope hosts. Default `false`; `vigil scan --active` overrides it for one run. |
| `prioritize.api_key` | string | Anthropic key for LLM prioritisation of scan findings. Use `${ANTHROPIC_API_KEY}`. Present ⇒ enabled; empty ⇒ severity sort. |
| `prioritize.model` | string | Claude model id. Default `claude-sonnet-5-5`; `claude-haiku-5-5` is cheaper, `claude-opus-5-5` strongest. |
| `prioritize.top_n` | int | How many findings the model is asked to rank. Default `5`. |
| `notify.report_dir` | string | Directory to save each report as a Markdown file. Empty ⇒ stdout only. |
| `notify.telegram_bot_token` | string | Telegram bot token; with the chat id, sends the report when there is news. |
| `notify.telegram_chat_id` | string | Telegram chat id to send to. |
| `notify.smtp_host` / `smtp_port` | string / int | SMTP server for email alerts (e.g. `smtp.gmail.com` / `587`). |
| `notify.smtp_user` / `smtp_password` | string | SMTP login. For Gmail use a Google App Password. Use `${SMTP_USER}` / `${SMTP_PASSWORD}`. |
| `notify.smtp_starttls` | bool | Use STARTTLS (default true). |
| `notify.email_from` / `email_to` | string | Sender and recipient(s, comma-separated). Email is sent only on news, and only when host + from + to are all set. |
| `state_dir` | string | Where to keep SQLite state. Overridden by `VIGIL_STATE_DIR`. |

Any `${VAR}` value is read from the environment, so secrets stay out of the file.

</details>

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
because KEV matching only compares your list against a public catalogue and touches no system.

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
  declared `vendor:product`). See [docs/architecture.md](docs/architecture.md).

## Development

```bash
uv venv && uv pip install -e '.[dev]'
.venv/bin/pytest            # 177 tests, all offline (HTTP mocked with respx)
```

The test suite makes no network calls, so it is safe to run in CI. The project layout, the `Source`
contract and the planned multi-agent design for later phases are documented in
[docs/architecture.md](docs/architecture.md).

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
have proven you own. See [docs/architecture.md](docs/architecture.md) for the agent layout.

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
- [docs/design-provenance.md](docs/design-provenance.md): what public sources the design draws on.
- [docs/architecture.md](docs/architecture.md): components, data flow, how to add a source.

## License

GNU Affero General Public License v3.0 or later (AGPL-3.0). See [LICENSE](LICENSE) and [NOTICE](NOTICE).
For a commercial licence (to use Vigil in a closed-source or hosted product without the AGPL's
source-publication obligations), contact the maintainer.

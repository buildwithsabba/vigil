# Architecture

Vigil v0.1 is a small Python CLI (`src/vigil/`). Everything runs in one process; state is a local
SQLite file.

## Components

| Component | File | Role |
|---|---|---|
| Config | `config.py` | Loads `vigil.yaml` (domains, products, keywords, keys, notify). `${VAR}` values come from the environment. |
| ScopeGuard | `scope.py` | Issues a token per domain, verifies DNS TXT `_vigil.<domain>` or `/.well-known/vigil-verify.txt`, re-verifies after 7 days. `verified()` is the only list of domains sources ever see; `require()` blocks anything else. |
| State | `state.py` | SQLite in `$VIGIL_STATE_DIR` (default `.vigil/`): seen findings (for "new only" reporting) with their triage status (`open`/`resolved`/`ignored`; set via `set_status`, audit-logged as `finding.status`, never reset by `record`), scope tokens and verification, and an append-only **hash-chained audit log** (each row stores the previous row's hash; `vigil audit` re-computes the chain). |
| Source protocol | `sources/base.py` | `name`, `description`, `enabled(ctx)`, `collect(ctx) -> list[Finding]`. `Context` carries the config, the verified domains and a shared HTTP client. |
| Sources | `sources/ct.py`, `kev.py`, `breach.py` | The passive early-warning feeds. |
| Runner | `runner.py` | Refreshes scope, runs each enabled source with error isolation, drops out-of-scope findings, records them, returns the new ones sorted by severity. |
| Scan (Phase 3) | `scan.py` | Orchestrates `vigil scan`: discovery → exposure (if `active_scan`) → prioritisation. Re-checks every target against scope before any active traffic, filters findings to scope, records them. |
| Discovery (Phase 3) | `sources/discovery.py` | **Passive.** Runs subfinder to enumerate subdomains of verified domains from public OSINT. New in-scope hosts become low-severity "new asset" findings. |
| Exposure (Phase 3) | `sources/exposure.py` | **Active.** Runs nuclei (with `-no-interactsh`) against in-scope hosts to assess known exposures. Only invoked when `active_scan` is on. |
| Prioritize (Phase 3) | `prioritize.py` | Optional LLM step: ranks the few findings that matter via the Anthropic API. Only finding text is sent; degrades to a severity sort with no key or on error. |
| Tooling | `tooling.py` | Runs subfinder/nuclei as external subprocesses (`have()` checks PATH; `run_jsonl()` parses their JSONL). A missing binary disables only its own step; Vigil never fails for it. |
| Report | `report.py` | Renders a watch run or a scan run as Markdown. |
| Notify | `notify.py` | Prints the report, writes it to `report_dir`, and sends Telegram (with triage buttons) and email only when there is something new. |
| Telegram | `telegram.py` | Sends alerts with "Resolved" / "Not relevant" buttons, and `Listener` (`vigil telegram-listen`): long-polls `getUpdates`, accepts callbacks only from the configured chat and only matching `v1:[rio]:<12 hex>`, and turns them into `State.set_status`. |
| Sensor events (Phase 4) | `sensor/events.py` | `HitEvent` (one interaction with a decoy; all fields attacker-controlled, treated as data) and `Verdict` (the detector's reading: suspicious, confidence, labels, severity name). |
| Honeypot (Phase 4) | `sensor/honeypot.py` | The HTTP decoy server (the **sink**). Turns each request into a `HitEvent`, runs `CanaryStore.match()` over its path/query/body to tag canary trips (`kind="canary"`, `canary_id`), and hands the event to the detector. |
| Detect (Phase 4) | `sensor/detect.py` | `classify()` reads a `HitEvent` plus recent history from that IP and returns a `Verdict`; a confident verdict becomes a CRITICAL `deception` Finding for the normal pipeline. |
| Canary (Phase 4) | `sensor/canary.py` | `CanaryStore`: mints canary tokens (`secrets.token_urlsafe`), persists them to a JSON registry (survives restarts), and `match()`es a known token embedded in a request path or body. Robust to a missing/corrupt file. |
| Code check | `codecheck/engine.py` | `check(root, Options)`: walks the repo, detects the stack, runs the rules, applies inline ignores and superseded-SQL filtering, groups matches into one `Finding` per rule and file (source `code-check`, key `RULE:path:anchor`). Offline. |
| Code check walker | `codecheck/walker.py`, `stack.py` | Git-aware file list (tracked + untracked not ignored, `--staged`, `--changed`), `.vigilignore`, size/binary/minified skips; stack detection and client/server file classification with one-level import resolution. |
| Code check rules | `codecheck/rules.py`, `rules/*.yaml`, `checks.py` | YAML pattern rules (regex with `all`/`any`/`not`, `inside-file`, `near`, client/server scope, config helpers) with mandatory bad/good examples, plus Python checks for SQL migrations (`sql_migrations.py`), auth handlers, secrets (`redact.py`) and lockfiles (`lockfiles.py` + `osv.py`). |
| Code check output | `codecheck/output.py`, `baseline.py`, `pipeline.py`, `cli.py` | Markdown/JSON/SARIF rendering (all passed through `redact.scrub`), baseline fingerprints, recording into State with auto-resolve on full scans, and the `vigil code-check` commands. `update-db` is the only networked step (public OSV + KEV). |

## Data flow

```
 vigil.yaml ──► Config ──► ScopeGuard ──(DNS TXT / .well-known)──► verified domains
                               │                                        │
                               └──► State.audit (hash chain)            ▼
                                                              Context(config, domains, http)
                                                                        │
                       ┌──────────────────────┬─────────────────────────┤
                       ▼                      ▼                         ▼
                 ct-lookalike           kev-exposure             breach-exposure
                  (crt.sh)            (CISA KEV + EPSS)              (HIBP)
                       └──────────────────────┴─────────────────────────┘
                                              │ Findings
                                              ▼
                              Runner: scope filter (defence in depth)
                                              │
                                              ▼
                              State.record ──► new findings only
                                              │
                                              ▼
                                Report (Markdown) ──► Notify
                                              stdout · reports/*.md · Telegram
```

## Scan data flow (Phase 3)

`vigil scan` reuses ScopeGuard, State and the audit log, and adds an active step behind a hard gate.

```
 vigil.yaml ──► Config ──► ScopeGuard.refresh() ──► verified domains
                                                          │
                              ┌───────────────────────────┤
                              ▼                            │
                      Discovery (subfinder)                │  PASSIVE (OSINT, no traffic)
                              │  subdomains                 │
                              ▼                             │
                      in_scope() filter ──► State.record_assets ──► "new asset" findings
                              │
   targets = verified domains + known in-scope hosts
                              │
                              ▼   (only if active_scan / --active)
          for each target: ScopeGuard.assert_in_scope(host)   ◄── HARD GATE before any traffic
                              │  in-scope targets only
                              ▼
                      Exposure (nuclei -no-interactsh) ──► in_scope() filter   ACTIVE (sends probes)
                              │  Findings
                              ▼
                      Prioritize (LLM, optional) ──► ranked few; else severity sort
                              │
                              ▼
                      State.record ──► new findings only ──► Report ──► Notify
```

- **Discovery is passive**: subfinder reads public sources and never touches your hosts.
- **Exposure is active**: nuclei sends probe traffic. It runs only when `active_scan` is true (config)
  or `--active` is passed, and only after each target passes `ScopeGuard.assert_in_scope()` — the hard
  gate that proves the host is a verified domain or an in-scope subdomain before a single request goes
  out. Findings are filtered to scope again afterwards, as defence in depth. `-no-interactsh` keeps
  nuclei from calling out to a shared interaction server.
- **Prioritisation sends only finding text** (titles, severities, details) to the API — no credentials,
  nothing identifying the user — and is skipped cleanly if no key is set or the call fails.

## Deception sensor data flow (Phase 4)

`vigil sensor` exposes a decoy HTTP server on a host you control. Nothing legitimate points at it, so
any interaction is already suspicious; the sensor's job is to classify it and feed it into the same
report/notify pipeline the passive sources use. It never blocks or retaliates — response is a
human-approved offender blocklist plus alerts.

```
 attacker request ──► Honeypot (sink)
                          │  build HitEvent (ip, method, path, headers, body preview)
                          │
                          ├──► CanaryStore.match(path / query / body)
                          │        └─ token found ──► kind="canary", canary_id=<id>
                          ▼
                     detect.classify(HitEvent, recent history from IP) ──► Verdict
                          │  (suspicious?, confidence, labels, severity_name)
                          ▼
                     CRITICAL "deception" Finding ──► State.record ──► new findings only
                          │
                          ▼
                     Report (Markdown) ──► Notify (stdout · reports/*.md · Telegram · email)
                          │
                          └──► offender blocklist (IPs) + alert ──► human decides (no auto-block)
```

- **Canary tokens** are planted outside the sensor (fake creds, config, docs) and refer back to
  `/canary/<token>`; a hit anywhere that contains a known token is matched to its id.
- **The sink never trusts input**: every `HitEvent` field is attacker-controlled data, never executed.
- **Response is staged, not taken**: the sensor emits the alert and the offender list; blocking,
  isolating or rotating is left to a human, inside their own network.

## Adding a source

1. Create `src/vigil/sources/<name>.py` with a class that implements the `Source` protocol: a short
   `name`, a one-line `description`, `enabled(ctx)` (return `False` if a required key or setting is
   missing) and `collect(ctx)`.
2. Register it in `all_sources()` in `src/vigil/sources/__init__.py`.
3. **It must be passive**: read public data (APIs, feeds, CT logs) about `ctx.domains` and declared
   products only. No scanning, probing or traffic to the organisation's systems or third parties'.
4. Use only `ctx.domains` (verified), never `ctx.config.domains`. Each `Finding.asset` must be a
   verified domain (or a subdomain of one) or `vendor:product` from the config, otherwise the runner
   drops it.
5. Give each finding a stable `key` so it is reported once, not on every run.
6. Raise on hard failure (the runner isolates it); use `ctx.http` so the User-Agent is consistent.
7. Add tests with mocked HTTP and a line in the README table and `docs/design-provenance.md`.

## Multi-agent layout (phases 3-4)

Phases 3 and 4 split the work into agents coordinated by a single orchestrator (`scan.py` plays that
role today). Every agent receives targets only through ScopeGuard, writes to the audit log, and any
action that changes something requires human approval. The Discovery, Exposure and Prioritization
agents now exist as the steps of `vigil scan`; the rest are still plans.

| Agent | Phase | Job | LLM? | Status |
|---|---|---|---|---|
| Coordinator | 3 | Schedules agents, enforces scope and approvals, merges results | Optional (planning); policy checks are deterministic | Partial (`scan.py` orchestrates the Phase 3 steps) |
| Scope | 1 | Ownership proof and re-verification | No | Done |
| Threat Intel / Early Warning | 2 | Passive sources of the v0.1 release | No (optional LLM summaries) | Done |
| Discovery | 3 | Subdomains and services of verified domains (e.g. subfinder) | No | Done (`sources/discovery.py`) |
| Exposure | 3 | Safe checks on discovered assets (e.g. nuclei with vetted templates) | No | Done (`sources/exposure.py`) |
| Prioritization | 3 | Ranks exposures by exploitability (KEV, EPSS) and business context | Yes | Done (`prioritize.py`) |
| Remediation | 3 | Explains fixes in plain language, drafts tickets/config changes | Yes | Planned |
| Validation | 3 | Re-tests after a fix to confirm it closed the exposure | Partly (interpreting results) | Planned |
| Deception | 4 | Plants and watches honeytokens and canaries on the sensor | No | Partial (sensor slice: `sensor/canary.py`, `honeypot.py`) |
| Detection | 4 | Spots attack patterns on the Linux sensor, including autonomous AI attack agents (machine-speed, systematic tool use) | Partly (classification) | Partial (sensor slice: `sensor/detect.py` classifies decoy hits) |
| Response | 4 | Proposes containment inside your own network (block, isolate, rotate); runs only after human approval; never hacks back | Yes (proposal), deterministic execution | Partial (sensor slice: emits an offender blocklist + alerts; never auto-blocks) |

Phase **4b** — network intrusion detection by sniffing traffic (Suricata/Zeek) and any inline/active
blocking — is **Planned** and out of scope for the current sensor slice, which only observes attackers
that interact with the decoy server.

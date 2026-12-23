"""Attacker-detection heuristics for the deception sensor (Phase 4).

A :class:`~vigil.sensor.events.HitEvent` is one request that reached a decoy
(a honeypot endpoint or a canary token). Nothing legitimate ever links to a
decoy, so *any* hit is inherently suspicious; :func:`classify` decides how, and
with how much confidence, by reading the single hit together with the recent
history from the same IP.

Everything here is pure, offline logic: no network, no I/O, stdlib only. Every
field of a ``HitEvent`` is attacker-controlled input and is treated as data to
inspect, never as something to execute.
"""

from __future__ import annotations

import statistics
from datetime import timedelta

from vigil.sensor.events import HitEvent, Verdict

# --------------------------------------------------------------------------- #
# Signatures
# --------------------------------------------------------------------------- #

# Substrings that, when found in a (lowercased) User-Agent, give away an
# automated scanner / exploitation tool rather than a human with a browser.
# Mapped to a short, stable label used in Verdict.labels as "tool:<name>".
# Order matters only for the reported name: the first match wins.
TOOL_SIGNATURES: dict[str, str] = {
    "sqlmap": "sqlmap",
    "nuclei": "nuclei",
    "nikto": "nikto",
    "masscan": "masscan",          # before "nmap" is irrelevant, but keep grouped
    "nmap": "nmap",
    "zgrab": "zgrab",
    "wpscan": "wpscan",
    "dirbuster": "dirbuster",
    "gobuster": "gobuster",
    "feroxbuster": "feroxbuster",
    "ffuf": "ffuf",
    "acunetix": "acunetix",
    "nessus": "nessus",
    "whatweb": "whatweb",
    "wfuzz": "wfuzz",
    "arachni": "arachni",
    "dirsearch": "dirsearch",
    "hydra": "hydra",
    "python-requests": "python-requests",
    "go-http-client": "go-http-client",
    "curl": "curl",
    "wget": "wget",
    "httpx": "httpx",
}

# Path fragments that mark a high-value target: config, secrets, admin panels,
# credential files. Presence of any of these in the requested path means the
# caller is reaching for something worth stealing.
SENSITIVE_HINTS: tuple[str, ...] = (
    ".env",
    ".git",
    "wp-login",
    "wp-admin",
    "admin",
    "phpmyadmin",
    "actuator",
    "/config",
    "id_rsa",
    ".aws",
    "backup",
    "shell",
    "xmlrpc",
)

# Tuning knobs for the behavioural heuristics. Named so the thresholds are
# obvious at the call site and easy to adjust.
_RATE_10S_THRESHOLD = 10        # >= this many hits within 10s -> rate:high
_RATE_60S_THRESHOLD = 30        # >= this many hits within 60s -> rate:high
_ENUMERATION_PATHS = 8          # >= this many distinct paths -> enumeration
_TIMING_MIN_EVENTS = 5          # need at least this many events to judge cadence
_TIMING_STDEV_MAX = 0.5         # seconds; gap jitter below this is machine-like
_TIMING_MEAN_MAX = 5.0          # seconds; and only when the cadence is fast

# Confidence baselines / floors for the various signals.
_BASE_CONFIDENCE = 0.4          # any decoy hit starts here
_CANARY_FLOOR = 0.9             # a triggered canary is near-certain compromise
_TOOL_FLOOR = 0.85              # a known tool fingerprint is strong evidence


def _tool_name(user_agent: str) -> str | None:
    """Return the tool label if the User-Agent carries a known scanner
    signature, else ``None``. Case-insensitive substring match."""
    ua = user_agent.lower()
    for needle, name in TOOL_SIGNATURES.items():
        if needle in ua:
            return name
    return None


def _looks_automated(event: HitEvent) -> bool:
    """A cheap heuristic for 'this does not look like a human in a browser'.

    Real browsers always send a non-trivial User-Agent. An empty or whitespace
    UA on a decoy hit is a weak tell of scripted access; we only use it for a
    small nudge, never as the sole reason for a verdict.
    """
    return not event.user_agent.strip()


def classify(event: HitEvent, history: list[HitEvent]) -> Verdict:
    """Classify a single decoy hit, given prior hits from the same IP.

    Parameters
    ----------
    event:
        The hit being judged.
    history:
        Prior hits from the *same* IP, chronological (oldest -> newest), NOT
        including ``event``. May be empty.

    Returns
    -------
    Verdict
        ``suspicious`` is always ``True`` for a decoy hit (nothing legitimate
        touches a decoy); ``confidence`` reflects how strong the evidence is.
    """
    labels: list[str] = []

    # --- Base: touching a decoy at all is already suspicious. ------------- #
    confidence = _BASE_CONFIDENCE
    labels.append("decoy:touched")

    # --- Canary token: a planted secret was actually used. ---------------- #
    # This is the strongest single signal: a canary id/token only exists inside
    # material we seeded, so its use means our bait was taken.
    if event.kind == "canary":
        labels.append("canary:triggered")
        confidence = max(confidence, _CANARY_FLOOR)

    # --- Tool fingerprint in the User-Agent. ------------------------------ #
    tool = _tool_name(event.user_agent)
    if tool is not None:
        labels.append(f"tool:{tool}")
        confidence = max(confidence, _TOOL_FLOOR)
    elif _looks_automated(event):
        # Empty/missing UA on an automated-looking hit: a small bump, not proof.
        labels.append("ua:empty")
        confidence += 0.1

    # --- Sensitive target in the requested path. -------------------------- #
    path = event.path.lower()
    if any(hint in path for hint in SENSITIVE_HINTS):
        labels.append("target:sensitive")
        confidence += 0.15

    # The full timeline for this IP: prior hits plus the current one.
    timeline = list(history) + [event]

    # --- Rate: bursts of hits in a short window. -------------------------- #
    # Count how many hits (including the current one) fall within the last 10s
    # and 60s, measured backwards from the current event's timestamp.
    now = event.ts
    within_10s = sum(1 for h in timeline if now - h.ts <= timedelta(seconds=10))
    within_60s = sum(1 for h in timeline if now - h.ts <= timedelta(seconds=60))
    if within_10s >= _RATE_10S_THRESHOLD or within_60s >= _RATE_60S_THRESHOLD:
        labels.append("rate:high")
        confidence += 0.25

    # --- Enumeration: probing many distinct paths. ------------------------ #
    distinct_paths = {h.path for h in timeline}
    if len(distinct_paths) >= _ENUMERATION_PATHS:
        labels.append("enumeration")
        confidence += 0.2

    # --- Timing regularity: machine-like, evenly-spaced requests. --------- #
    # With enough events we look at the inter-arrival gaps. A human clicks
    # irregularly; a script fires on a near-constant cadence, so low gap
    # variance combined with a short mean gap is a tell of automation.
    if len(timeline) >= _TIMING_MIN_EVENTS:
        times = sorted(h.ts for h in timeline)
        gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
        if gaps:
            mean_gap = statistics.fmean(gaps)
            # pstdev: we treat these gaps as the whole population, and it is
            # defined for a single gap (returns 0.0) unlike sample stdev.
            stdev_gap = statistics.pstdev(gaps)
            if stdev_gap < _TIMING_STDEV_MAX and mean_gap < _TIMING_MEAN_MAX:
                labels.append("automated:timing")
                confidence += 0.15

    # --- Clamp and summarise. --------------------------------------------- #
    confidence = max(0.0, min(1.0, confidence))
    reason = _build_reason(event, labels)

    # A decoy hit is always suspicious; confidence carries the nuance.
    return Verdict(
        suspicious=True,
        confidence=confidence,
        labels=labels,
        reason=reason,
    )


def _build_reason(event: HitEvent, labels: list[str]) -> str:
    """Compose a concise, one-sentence explanation from the strongest labels.

    The sentence is ordered from most to least damning so the lede reads like a
    human triage note, and it always ends by naming the decoy that was hit.
    """
    parts: list[str] = []

    if "canary:triggered" in labels:
        parts.append("a planted canary token was used")

    tool_label = next((l for l in labels if l.startswith("tool:")), None)
    if tool_label is not None:
        parts.append(f"request came from {tool_label.split(':', 1)[1]}")
    elif "ua:empty" in labels:
        parts.append("request had no User-Agent")

    if "rate:high" in labels:
        parts.append("at a high request rate")
    if "enumeration" in labels:
        parts.append("probing many distinct paths")
    if "automated:timing" in labels:
        parts.append("on a machine-like cadence")
    if "target:sensitive" in labels:
        parts.append("reaching for a sensitive target")

    where = f"the {event.kind} decoy {event.path}".rstrip()
    if not parts:
        # Only the base signal fired: a plain, unadorned decoy touch.
        return f"Hit on {where} from {event.ip or 'an unknown IP'}."

    return f"Hit on {where} from {event.ip or 'an unknown IP'}: " + ", ".join(parts) + "."

"""How soon a finding needs a human: a 2-to-5 urgency bar, so nobody has to judge relevance.

Rule based, no AI, and it only reads what the finding already carries (source,
severity, the key, the title and the detail the source wrote). It adds no new
numbers: the bar is a translation of Vigil's own evidence into "when to look".

    5  🟥🟥🟥🟥🟥 Act today
    4  🟧🟧🟧🟧⬜ Check this week
    3  🟨🟨🟨⬜⬜ Look when you can
    2  🟨🟨⬜⬜⬜ Probably fine, just FYI

The rules, per source:

- deception: a canary token was used, or the decoy hit is CRITICAL (known attack
  tool or high confidence) -> 5; HIGH -> 4; anything lower -> 3.
- kev-exposure: the version check says the version you run is affected -> 5; CRITICAL
  (ransomware use, added to KEV in the last 30 days, or EPSS at/above your threshold)
  -> 5; otherwise (exploited in the wild, your version unknown) -> 4.
- ct-lookalike: a certificate for one of your own names ("cert:" key) -> 2; a lookalike
  that is a typo of your domain or carries phishing words (HIGH) -> 5; a name that
  only contains your brand (MEDIUM) -> 4.
- breach-exposure: passwords in a recent breach (CRITICAL) -> 5; passwords (HIGH)
  -> 4; no passwords -> 3.
- discovery (a new subdomain in scope) -> 3.
- code-check: the rule's urgency ("Rule urgency: N." in the detail), capped by the
  rule's confidence ("Confidence: low|medium|high."): low at most 3, medium at most 4.
- everything else, including exposure (nuclei): by severity, CRITICAL 5, HIGH 4,
  MEDIUM 3, LOW/INFO 2.
"""

from __future__ import annotations

import re

from .models import Finding, Severity

LEVELS = {
    5: ("🟥🟥🟥🟥🟥", "Act today"),
    4: ("🟧🟧🟧🟧⬜", "Check this week"),
    3: ("🟨🟨🟨⬜⬜", "Look when you can"),
    2: ("🟨🟨⬜⬜⬜", "Probably fine, just FYI"),
}

_BY_SEVERITY = {Severity.CRITICAL: 5, Severity.HIGH: 4, Severity.MEDIUM: 3,
                Severity.LOW: 2, Severity.INFO: 2}

_CODE_URGENCY = re.compile(r"Rule urgency: ([2-5])\.")
_CODE_CONFIDENCE = re.compile(r"Confidence: (low|medium|high)\.")
_CONFIDENCE_CAP = {"low": 3, "medium": 4, "high": 5}

# The sentence kev-exposure writes when the version you run is inside a vulnerable range
# (see nvd.vulnerable). "Could not be checked" notes do not match.
_VERSION_AFFECTED = re.compile(
    r"Version check: You run [^;]+?(?:; fixed in |, which is inside a vulnerable range)")


def level(f: Finding) -> int:
    """The urgency level, 2 (FYI) to 5 (act today). See the module docstring."""
    src, sev = f.source, Severity(int(f.severity))
    if src == "deception":
        if "canary" in (f.title or "").lower() or sev >= Severity.CRITICAL:
            return 5
        return 4 if sev >= Severity.HIGH else 3
    if src == "kev-exposure":
        if _VERSION_AFFECTED.search(f.detail or "") or sev >= Severity.CRITICAL:
            return 5
        return 4
    if src == "ct-lookalike":
        if (f.key or "").startswith("cert:"):
            return 2
        return 5 if sev >= Severity.HIGH else 4
    if src == "breach-exposure":
        return {Severity.CRITICAL: 5, Severity.HIGH: 4}.get(sev, 3)
    if src == "discovery":
        return 3
    if src == "code-check":
        u = _CODE_URGENCY.search(f.detail or "")
        c = _CODE_CONFIDENCE.search(f.detail or "")
        if u:
            n = int(u.group(1))
            return min(n, _CONFIDENCE_CAP[c.group(1)] if c else 4)
    return _BY_SEVERITY[sev]


def urgency(f: Finding) -> tuple[int, str]:
    """(level, "<bar> <label>"), e.g. (5, "🟥🟥🟥🟥🟥 Act today")."""
    n = level(f)
    bar, label = LEVELS[n]
    return n, f"{bar} {label}"


def bar(n: int) -> str:
    return LEVELS[n][0]


def label(n: int) -> str:
    return LEVELS[n][1]

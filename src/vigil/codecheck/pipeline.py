"""Code-check findings in Vigil's state: new-only alerts, auto-resolve, audit log."""

from __future__ import annotations

import re

from ..state import State
from .engine import SOURCE, CheckResult
from .rules import CONF_RANK

AUTO_NOTE = "no longer found by code-check"
REOPEN_NOTE = "found again by code-check"
_CONF = re.compile(r"Confidence: (low|medium|high)\.")


def record(state: State, res: CheckResult, min_confidence: str = "medium"):
    """Store the findings; return (new or reopened findings, fingerprints auto-resolved).

    A finding that stops matching is marked resolved, but only on a full scan and only if
    this run could have reported it (its rule ran, at a confidence this run includes).
    A finding auto-resolved earlier that matches again is reopened.
    """
    findings = [cf.finding for cf in res.findings]
    reopened = []
    for f in findings:
        row = state.db.execute("SELECT status, status_note FROM findings WHERE fingerprint=?",
                               (f.fingerprint,)).fetchone()
        if row and row["status"] == "resolved" and (row["status_note"] or "") == AUTO_NOTE:
            state.set_status(f.fingerprint, "open", note=REOPEN_NOTE, via="code-check")
            reopened.append(f)
    new = state.record(findings)
    resolved: list[str] = []
    if res.full and not res.nothing_checked:
        ran = set(res.rules_run)

        def covered(row) -> bool:
            rule = (row["key"] or "").split(":", 1)[0]
            m = _CONF.search(row["detail"] or "")
            conf = m.group(1) if m else "medium"
            return rule in ran and CONF_RANK[conf] >= CONF_RANK[min_confidence]

        resolved = state.resolve_missing(SOURCE, res.asset, {f.fingerprint for f in findings},
                                         AUTO_NOTE, via="code-check", covered=covered)
    state.audit("code-check.run", res.asset, {
        "files": res.files_selected, "findings": len(findings), "new": len(new),
        "reopened": len(reopened), "auto_resolved": len(resolved),
        "counts": {str(k): v for k, v in res.counts.items()}, "full": res.full,
        "rules": len(res.rules_run)})
    return new + reopened, resolved

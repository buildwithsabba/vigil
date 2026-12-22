"""Render a code-check result: Markdown, JSON, SARIF 2.1.0.

Every rendered string passes through `scrub()` once more before it leaves, so a
secret value can never reach an output even if a rule forgot to redact.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from .. import __version__
from ..state import short_fp
from ..urgency import LEVELS
from .engine import DISCLAIMER, CheckResult, CodeFinding
from .osv import ATTRIBUTION
from .redact import scrub

CATEGORY_ORDER = ["payment", "secrets", "supabase", "auth", "xss", "cors", "dependencies",
                  "meta"]


NOTHING = ("There is no code in this folder that code-check can read. "
           "Is it the right folder?")


def _detail_parts(cf: CodeFinding) -> dict:
    lines = sorted({m.line for m in cf.matches})
    notes = []
    for m in cf.matches:
        if m.note and m.note not in notes:
            notes.append(m.note)
    return {"lines": lines, "notes": notes}


def markdown(res: CheckResult) -> str:
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    out = [f"# Vigil code-check · {res.asset} · {day}", ""]
    scope = "changed files only" if not res.full else "whole repository"
    out.append(f"Mode: offline · {scope} · {res.files_selected} of {res.files_scanned} files · "
               f"{len(res.rules_run)} rules · {res.seconds:.1f}s")
    out.append(f"Stack: {', '.join(res.stacks) or 'not detected'}")
    c = res.counts
    out.append("")
    if not res.findings:
        if res.nothing_checked:
            out.append(f"**Nothing was checked.** {NOTHING}")
        elif not res.files_selected:
            out.append("No changed files to check.")
        else:
            out.append(f"No findings at the selected confidence in {res.files_selected} file(s).")
            if not res.stacks:
                out.append("No framework that code-check knows was recognised, so few rules applied.")
    else:
        out.append(f"**{len(res.findings)} finding(s)**: " + " · ".join(
            f"{LEVELS[n][0]} {c[n]}" for n in (5, 4, 3, 2) if c[n]))
    for n in (5, 4, 3, 2):
        group = [f for f in res.findings if f.urgency == n]
        if not group:
            continue
        out += ["", f"## {LEVELS[n][0]} {LEVELS[n][1]} ({len(group)})", ""]
        group.sort(key=lambda f: (CATEGORY_ORDER.index(f.rule.category)
                                  if f.rule.category in CATEGORY_ORDER else 99, f.rule.id, f.path))
        for cf in group:
            parts = _detail_parts(cf)
            f = cf.finding
            out.append(f"### {f.title}")
            out.append(f"id `{short_fp(f.fingerprint)}` · {cf.rule.category} · confidence "
                       f"{cf.confidence} · {cf.rule.cwe or ''}".rstrip(" ·"))
            shown = ", ".join(str(x) for x in parts["lines"][:20])
            out.append(f"- **Where:** `{cf.path}` line{'s' if len(parts['lines']) > 1 else ''} "
                       f"{shown}")
            out.append(f"- **Why it matters:** {cf.lead.message or cf.rule.message}")
            for note in parts["notes"][:10]:
                out.append(f"- {note}")
            out.append(f"- **Fix:** {cf.rule.fix}")
            out.append(f"- Docs: {cf.rule.docs}")
            out.append("")
    if res.ignored:
        out.append(f"_{res.ignored} match(es) suppressed by `vigil-ignore` comments with a reason._")
    for note in res.notes:
        out.append(f"_{note}_")
    if res.skipped:
        out.append(f"_Skipped (over 1 MB): {', '.join(res.skipped[:10])}"
                   + (" …" if len(res.skipped) > 10 else "") + "_")
    out += ["", "---", f"_{DISCLAIMER}_"]
    if res.osv_used:
        out.append(f"_{ATTRIBUTION}_")
    out.append("_Triage with `vigil findings resolve|ignore <id>` (with --notify or vigil watch)._")
    return scrub("\n".join(out).rstrip() + "\n")


def to_dict(res: CheckResult) -> dict:
    items = []
    for cf in res.findings:
        f = cf.finding
        parts = _detail_parts(cf)
        items.append({
            "rule": cf.rule.id, "title": f.title, "category": cf.rule.category,
            "path": cf.path, "line": cf.lead.line, "lines": parts["lines"],
            "occurrences": len(cf.matches), "urgency": cf.urgency,
            "confidence": cf.confidence, "severity": f.severity.label,
            "fingerprint": f.fingerprint, "id": short_fp(f.fingerprint), "anchor": cf.anchor,
            "cwe": cf.rule.cwe, "owasp": cf.rule.owasp,
            "message": cf.lead.message or cf.rule.message, "notes": parts["notes"],
            "fix": cf.rule.fix, "docs": cf.rule.docs,
        })
    return {"tool": "vigil code-check", "version": __version__, "offline": True,
            "asset": res.asset, "root": res.root.name, "stacks": res.stacks,
            "files_scanned": res.files_scanned, "files_selected": res.files_selected,
            "full_scan": res.full, "rules_run": res.rules_run,
            "counts": {str(k): v for k, v in res.counts.items()}, "ignored": res.ignored,
            "notes": res.notes, "findings": items, "disclaimer": DISCLAIMER,
            **({"attribution": ATTRIBUTION} if res.osv_used else {})}


def to_json(res: CheckResult) -> str:
    return scrub(json.dumps(to_dict(res), indent=2, ensure_ascii=False)) + "\n"


_SARIF_LEVEL = {5: "error", 4: "error", 3: "warning", 2: "note"}
_SEC_SEVERITY = {5: "9.5", 4: "7.5", 3: "5.0", 2: "2.0"}
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def to_sarif(res: CheckResult, rules=None) -> str:
    from .rules import load_rules

    rules = rules if rules is not None else load_rules()
    used = {cf.rule.id for cf in res.findings}
    ids = [r for r in rules if r.id in res.rules_run or r.id in used]
    index = {r.id: i for i, r in enumerate(ids)}
    driver_rules = []
    for r in ids:
        tags = ["security", r.category]
        if r.cwe:
            tags.append(f"external/cwe/{r.cwe.lower()}")
        if r.owasp:
            tags.append(f"owasp/{r.owasp}")
        driver_rules.append({
            "id": r.id, "name": r.title.replace(" ", ""),
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.message},
            "help": {"text": f"{r.message}\n\nFix: {r.fix}",
                     "markdown": f"{r.message}\n\n**Fix:** {r.fix}\n\n[Docs]({r.docs})"},
            "helpUri": r.docs,
            "defaultConfiguration": {"level": _SARIF_LEVEL[r.max_urgency]},
            "properties": {"tags": tags, "precision": {"high": "high", "medium": "medium",
                                                       "low": "low"}[r.confidence],
                           "security-severity": _SEC_SEVERITY[r.max_urgency]},
        })
    results = []
    for cf in res.findings:
        f = cf.finding
        parts = _detail_parts(cf)
        msg = f"{f.title}. {cf.lead.message or cf.rule.message}"
        if parts["notes"]:
            msg += " " + "; ".join(parts["notes"][:5]) + "."
        msg += f" Fix: {cf.rule.fix}"
        locs = [{"physicalLocation": {"artifactLocation": {"uri": cf.path,
                                                           "uriBaseId": "%SRCROOT%"},
                                      "region": {"startLine": max(1, m.line)}}}
                for m in sorted(cf.matches, key=lambda m: m.line)[:10]]
        results.append({
            "ruleId": cf.rule.id, "ruleIndex": index.get(cf.rule.id, 0),
            "level": _SARIF_LEVEL[cf.urgency], "message": {"text": msg},
            "locations": locs[:1], **({"relatedLocations": [
                {**loc, "id": i} for i, loc in enumerate(locs[1:], 1)]} if len(locs) > 1 else {}),
            "partialFingerprints": {"vigilAnchor/v1": cf.anchor},
            "properties": {"urgency": cf.urgency, "confidence": cf.confidence,
                           "vigilFingerprint": f.fingerprint,
                           "security-severity": _SEC_SEVERITY[cf.urgency]},
        })
    doc = {
        "$schema": SARIF_SCHEMA, "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Vigil code-check", "version": __version__,
                                "informationUri": "https://thevigil.dev",
                                "rules": driver_rules}},
            "results": results,
            "properties": {"disclaimer": DISCLAIMER},
        }],
    }
    return scrub(json.dumps(doc, indent=2, ensure_ascii=False)) + "\n"

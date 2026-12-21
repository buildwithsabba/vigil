"""Turn a run into a short report a non-specialist can act on."""

from __future__ import annotations

from datetime import datetime, timezone

from .models import Severity
from .runner import RunResult
from .state import short_fp
from .urgency import urgency

ICON = {
    Severity.CRITICAL: "🔴", Severity.HIGH: "🟠", Severity.MEDIUM: "🟡",
    Severity.LOW: "🔵", Severity.INFO: "⚪",
}


def markdown(org: str, r: RunResult) -> str:
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    lines = [f"# Vigil · {org} · {day}", ""]
    if not r.domains:
        lines += ["No verified domains, so nothing was checked.",
                  "Run `vigil scope show` and add the DNS record it prints."]
        return "\n".join(lines)

    lines.append(f"Checked: {', '.join(r.domains)}")
    if not r.new:
        lines += ["", "Nothing new since the last run. ✅"]
    else:
        lines += ["", f"**{len(r.new)} new signal(s)**", ""]
        for f in r.new:
            lines.append(f"{ICON[f.severity]} **{f.title}**  "
                         f"({f.severity.label}, {f.source}, id {short_fp(f.fingerprint)})")
            lines.append(f"   {urgency(f)[1]}")
            if f.detail:
                lines.append(f"   {f.detail}")
            if f.url:
                lines.append(f"   {f.url}")
            lines.append("")
        lines.append("_Mark one handled with `vigil findings resolve <id>` "
                     "or `vigil findings ignore <id>`._")
        lines.append("")
    for note in getattr(r, "notes", []):
        lines.append(f"_{note}_")
    if r.skipped:
        lines.append(f"_Not configured: {', '.join(r.skipped)}_")
    for name, err in r.errors.items():
        lines.append(f"_⚠️ {name} failed: {err}_")
    return "\n".join(lines).rstrip() + "\n"


def scan_markdown(org: str, r) -> str:
    """Report for a Phase 3 `vigil scan` (discovery + exposure + prioritisation)."""
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    lines = [f"# Vigil scan · {org} · {day}", ""]
    if not r.domains:
        return "\n".join(lines + [
            "No verified domains, so nothing was scanned.",
            "Run `vigil scope show` and verify a domain first."]) + "\n"

    lines.append(f"Scope: {len(r.domains)} domain(s), {len(r.targets)} target host(s). "
                 f"Active scan: {'on' if r.active else 'off'}.")
    if r.new_assets:
        lines.append(f"New hosts discovered: {', '.join(r.new_assets)}")

    # The LLM's few-that-matter picture goes first, when available.
    if r.priority and r.priority.ranked:
        lines += ["", "## What matters most", ""]
        if r.priority.summary:
            lines += [r.priority.summary, ""]
        for i, p in enumerate(r.priority.ranked, 1):
            f = p.finding
            lines.append(f"{i}. {ICON[f.severity]} **{f.title}** ({f.severity.label})")
            if p.rationale:
                lines.append(f"   {p.rationale}")
        lines.append("")

    if not r.new:
        lines += ["", "No new findings since the last scan. ✅"]
    else:
        lines += ["", f"## {len(r.new)} new finding(s)", ""]
        for f in r.new:
            lines.append(f"{ICON[f.severity]} **{f.title}**  "
                         f"({f.severity.label}, {f.source}, id {short_fp(f.fingerprint)})")
            lines.append(f"   {urgency(f)[1]}")
            if f.detail:
                lines.append(f"   {f.detail}")
            if f.url:
                lines.append(f"   {f.url}")
            lines.append("")
        lines.append("_Mark one handled with `vigil findings resolve <id>` "
                     "or `vigil findings ignore <id>`._")

    for note in r.notes:
        lines.append(f"_{note}_")
    for name, err in r.errors.items():
        lines.append(f"_⚠️ {name} failed: {err}_")
    return "\n".join(lines).rstrip() + "\n"

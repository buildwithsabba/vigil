"""Run every enabled source over the verified scope and keep only new findings."""

from __future__ import annotations

from dataclasses import dataclass, field

from .config import Config
from .models import Finding
from .scope import ScopeGuard
from .sources import Context, all_sources
from .sources.base import make_http
from .state import State


@dataclass
class RunResult:
    domains: list[str]
    new: list[Finding] = field(default_factory=list)
    total: int = 0
    errors: dict[str, str] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)    # one-line run notes from sources
    checked: list[str] = field(default_factory=list)  # sources that ran without an error


def run(config: Config, state: State) -> RunResult:
    guard = ScopeGuard(config.domains, state)
    guard.refresh()
    domains = guard.verified()
    result = RunResult(domains=domains)
    if not domains:
        return result

    with make_http() as http:
        ctx = Context(config=config, domains=domains, http=http)
        found: list[Finding] = []
        for src in all_sources():
            if not src.enabled(ctx):
                result.skipped.append(src.name)
                continue
            try:
                items = src.collect(ctx)
            except Exception as exc:  # one broken feed must not stop the others
                result.errors[src.name] = f"{type(exc).__name__}: {exc}"
                state.audit("source.error", src.name, {"error": str(exc)[:500]})
                continue
            # Defence in depth: drop anything about an asset outside verified scope
            # (products are declared, not domains, so they pass through).
            items = [f for f in items if _in_scope(f.asset, domains, config)]
            found.extend(items)
            result.checked.append(src.name)
            notes = list(getattr(src, "notes", None) or [])
            result.notes.extend(f"{src.name}: {n}" for n in notes)
            state.audit("source.run", src.name,
                        {"findings": len(items), **({"notes": notes} if notes else {})})

    result.total = len(found)
    result.new = sorted(state.record(found), key=lambda f: -f.severity)
    return result


def _in_scope(asset: str, domains: list[str], config: Config) -> bool:
    a = asset.lower()
    if any(a == d or a.endswith("." + d) for d in domains):
        return True
    return any(a == f"{p.vendor}:{p.product}" for p in config.products)

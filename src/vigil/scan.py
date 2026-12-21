"""Phase 3 orchestration: discover assets, assess exposure in scope, prioritise.

Flow:
  1. Refresh scope; get verified domains.
  2. Discovery (subfinder, passive) enumerates subdomains of those domains.
  3. New hosts are persisted and reported as low-severity "new asset" findings.
  4. If active_scan is on, Exposure (nuclei) probes the in-scope targets — every
     target is re-checked against scope first, as a hard gate before any traffic.
  5. All findings are recorded (new ones surface) and, if enabled, an LLM ranks
     the few that matter most.

Discovery and Exposure are imported lazily so the rest of the CLI works before
those modules exist, and so a missing binary only disables its own step.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .config import Config
from .models import Finding, Severity
from .prioritize import PriorityResult, prioritize
from .scope import ScopeError, ScopeGuard
from .sources.base import make_http
from .state import State

DISCOVERY_TIMEOUT = 120
EXPOSURE_TIMEOUT = 600


@dataclass
class ScanResult:
    domains: list[str]
    targets: list[str] = field(default_factory=list)
    new_assets: list[str] = field(default_factory=list)
    new: list[Finding] = field(default_factory=list)
    total: int = 0
    active: bool = False
    priority: PriorityResult | None = None
    errors: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


def scan(config: Config, state: State) -> ScanResult:
    from .sources.discovery import Discovery
    from .sources.exposure import Exposure

    guard = ScopeGuard(config.domains, state)
    guard.refresh()
    domains = guard.verified()
    result = ScanResult(domains=domains, active=config.active_scan)
    if not domains:
        return result

    collected: list[Finding] = []

    with make_http() as http:
        # --- discovery (passive) ---------------------------------------
        disco = Discovery()
        if disco.available():
            try:
                pairs = disco.discover(domains, http)
                # Keep only hosts inside verified scope (subdomains of owned domains).
                pairs = [(h, d) for h, d in pairs if guard.in_scope(h)]
                result.new_assets = state.record_assets(
                    [(h, d, disco.name) for h, d in pairs]
                )
                collected.extend(_asset_findings(result.new_assets, domains))
                state.audit("scan.discovery", "subfinder", {"hosts": len(pairs)})
            except Exception as exc:
                result.errors[disco.name] = f"{type(exc).__name__}: {exc}"
                state.audit("source.error", disco.name, {"error": str(exc)[:500]})
        else:
            result.notes.append("discovery skipped: subfinder not installed")

        # Targets = verified domains + every in-scope host we know about.
        targets = sorted({*domains, *(h for h in state.known_assets() if guard.in_scope(h))})
        result.targets = targets

        # --- exposure (active; off by default) -------------------------
        if config.active_scan:
            expo = Exposure()
            if expo.available():
                safe: list[str] = []
                for host in targets:
                    try:
                        guard.assert_in_scope(host)  # hard gate before any traffic
                        safe.append(host)
                    except ScopeError:
                        result.notes.append(f"skipped out-of-scope target: {host}")
                try:
                    items = expo.scan(safe, http)
                    items = [f for f in items if guard.in_scope(f.asset)]
                    collected.extend(items)
                    state.audit("scan.exposure", "nuclei",
                                {"targets": len(safe), "findings": len(items)})
                except Exception as exc:
                    result.errors[expo.name] = f"{type(exc).__name__}: {exc}"
                    state.audit("source.error", expo.name, {"error": str(exc)[:500]})
            else:
                result.notes.append("exposure skipped: nuclei not installed")
        else:
            result.notes.append("exposure skipped: active_scan is off (set active_scan: true to enable)")

        # --- prioritise (LLM; optional) --------------------------------
        result.total = len(collected)
        # Findings a human already resolved or ignored do not compete for attention.
        open_items = [f for f in collected if state.status_of(f.fingerprint) in (None, "open")]
        if open_items:
            result.priority = prioritize(open_items, config.prioritize, http)

    result.new = sorted(state.record(collected), key=lambda f: -f.severity)
    return result


def _asset_findings(new_hosts: list[str], domains: list[str]) -> list[Finding]:
    out = []
    for host in new_hosts:
        parent = next((d for d in domains if host == d or host.endswith("." + d)), host)
        out.append(Finding(
            source="discovery",
            key=host,
            severity=Severity.LOW,
            title=f"New subdomain in scope: {host}",
            asset=host,
            detail=(
                f"{host} appeared as a subdomain of {parent}. A newly exposed host widens "
                "your attack surface. Confirm it is meant to be public, that it is patched, "
                "and that it belongs in your inventory."
            ),
            url=f"https://{host}",
        ))
    return out

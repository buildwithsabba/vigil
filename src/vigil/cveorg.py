"""Decide from a CVE.org (CVE JSON 5) record whether a version is affected.

Used as a fallback when NVD is unreachable or has no usable range. Reads the
`affected` blocks of the CNA container and of any ADP containers (for example
CISA's), matched by vendor/product or by their `cpes`. Version entries follow
the CVE 5 schema: `version` is the start of a range closed by `lessThan` or
`lessThanOrEqual`, or an exact version when neither is present; entries that
match nobody fall back to the block's `defaultStatus`. Same fail-safe rules
as NVD: anything uncertain is UNKNOWN, and the caller reports it.
"""

from __future__ import annotations

from .nvd import (PATCHED, UNKNOWN, VULNERABLE, Assessment, _cpe_fields, _name_matches, _norm,
                  max_version, patched, vulnerable)
from .versions import compare

SOURCE = "CVE.org"
# Placeholders CNAs put in `version` to mean "from the beginning".
_OPEN_START = {"", "0", "*", "-", "n/a", "unspecified", "all", "unknown"}


def assess(rec: dict | None, version: str, vendors: set[str], names: set[str]) -> Assessment:
    if rec is None:
        return Assessment(UNKNOWN, "CVE.org could not be reached or returned no record, so the "
                                   "version could not be checked.", source=SOURCE)
    try:
        blocks = _blocks(rec, {_norm(v) for v in vendors}, names)
        results = [_block(b, version) for b in blocks]
    except (AttributeError, TypeError):
        blocks, results = [], []
    results = [r for r in results if r is not None]
    if not results:
        return Assessment(UNKNOWN, "CVE.org lists no usable version range for this product, so "
                                   "the version could not be checked.", source=SOURCE)

    vuln = [fix for status, fix in results if status == VULNERABLE]
    if vuln:
        known = [f for f in vuln if f]
        return vulnerable(version, max_version(known) if known else None, SOURCE)
    if all(status == PATCHED for status, _ in results):
        fixes = [f for _, f in results if f]
        return patched(version, max_version(fixes) if fixes else None, SOURCE)
    return Assessment(UNKNOWN, f"You run {version}; CVE.org's version data for this product could "
                               "not be compared with it with certainty, so it is reported to be "
                               "on the safe side.", source=SOURCE)


def _blocks(rec: dict, vendors: set[str], names: set[str]) -> list[dict]:
    containers = rec.get("containers") or {}
    raw = list((containers.get("cna") or {}).get("affected") or [])
    for adp in containers.get("adp") or []:
        raw.extend((adp or {}).get("affected") or [])
    return [b for b in raw if isinstance(b, dict) and _block_matches(b, vendors, names)]


def _block_matches(b: dict, vendors: set[str], names: set[str]) -> bool:
    if _norm(b.get("vendor", "")) in vendors and _name_matches(b.get("product", ""), names):
        return True
    for cpe in b.get("cpes") or []:
        f = _cpe_fields(cpe)
        if len(f) >= 5 and _norm(f[3]) in vendors and _name_matches(f[4], names):
            return True
    return False


def _block(b: dict, version: str) -> tuple[str, str | None] | None:
    """(status, fix) for one affected block, or None when it carries no version data."""
    entries = [e for e in b.get("versions") or [] if isinstance(e, dict)]
    default = str(b.get("defaultStatus") or "unknown").lower()
    if not entries and default not in ("affected", "unaffected"):
        return None

    hits: list[str] = []            # statuses of entries containing `version`
    unsure = False
    fixes: list[str] = []           # every fix an affected range gives
    inside_fixes: list[str] = []    # fixes of affected ranges that contain `version`
    settled, any_affected_range = True, False
    for e in entries:
        status = str(e.get("status", "")).lower()
        where, fix = _contains(version, e)
        if where == "inside":
            hits.append(status)
        elif where == "unsure":
            unsure = True
        if status != "affected":
            continue
        is_range = bool(e.get("lessThan") or e.get("lessThanOrEqual"))
        any_affected_range = any_affected_range or is_range
        if fix:
            fixes.append(fix)
            if where == "inside":
                inside_fixes.append(fix)
        # Past the end of a range, or before its start, is clear. Not being one exact
        # listed version is not: such lists are often incomplete.
        if not (where == "end" or (where == "outside" and is_range)):
            settled = False

    fix = max_version(fixes) if fixes else None
    if "affected" in hits:
        return VULNERABLE, (max_version(inside_fixes) if inside_fixes else None)
    if unsure:
        return UNKNOWN, None
    if "unaffected" in hits:
        return PATCHED, fix
    if default == "unaffected":
        return PATCHED, fix
    if default == "affected":
        return VULNERABLE, None
    # No defaultStatus (common): past the end of every affected range counts as fixed.
    if any_affected_range and settled:
        return PATCHED, fix
    return UNKNOWN, None


def _contains(version: str, e: dict) -> tuple[str, str | None]:
    """'inside', 'end' (at or past the range end), 'outside' (before its start or not this
    exact version) or 'unsure', plus the fixed version a `lessThan` gives."""
    lt, lte = e.get("lessThan"), e.get("lessThanOrEqual")
    start = str(e.get("version") or "").strip()
    if not (lt or lte):
        if start.lower() in _OPEN_START:
            return "unsure", None
        c = compare(version, start)
        if c is None:
            return "unsure", None
        return ("inside" if c == 0 else "outside"), None

    end = str(lt or lte)
    if "*" in end:
        return "unsure", None       # wildcard ends like "14.*" are not compared
    c_end = compare(version, end)
    if c_end is None:
        return "unsure", (end if lt else None)
    past_end = c_end >= 0 if lt else c_end > 0
    if past_end:
        return "end", (end if lt else None)
    # Some CNAs (Chrome among them) write the fix in `version` too; a start at or
    # after the end means "from the beginning".
    if start.lower() not in _OPEN_START and (compare(start, end) or 0) < 0:
        c_start = compare(version, start)
        if c_start is None:
            return "unsure", (end if lt else None)
        if c_start < 0:
            return "outside", (end if lt else None)
    return "inside", (end if lt else None)

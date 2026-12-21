"""Fixed-version lookups in the NVD CVE API 2.0, for version-aware KEV matching.

Only public NVD data is read. Responses are cached on disk in the state dir
(`nvd-cache/<CVE>.json`, 7 days) and requests are rate limited to what NVD
allows without a key (5 per rolling 30 seconds; 50 with `NVD_API_KEY`).
Every failure path returns None so the caller can fail safe: a CVE whose
version could not be checked is still reported.
"""

from __future__ import annotations

import json
import os
import re
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path

import httpx

from .versions import compare

NVD_API_URL = "https://services.nvd.nist.gov/rest/api/2.0/cves"
CVEORG_API_URL = "https://cveawg.mitre.org/api/cve/"
CVEORG_INTERVAL = 1.0       # seconds between CVE.org requests
CACHE_TTL = 7 * 24 * 3600
MAX_LOOKUPS = 40            # network lookups per run; beyond that, fail safe
WINDOW = 30.0               # NVD rate limit window, seconds
LIMIT_NO_KEY, LIMIT_KEY = 5, 50

# Names NVD uses in CPEs that differ from the KEV / declared product name.
PRODUCT_ALIASES = {
    "chromium": ("chrome",),
    "chrome": ("chromium",),
    "macos": ("mac_os_x", "mac_os"),
    "edge": ("edge_chromium",),
}

PATCHED, VULNERABLE, UNKNOWN = "patched", "vulnerable", "unknown"
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


@dataclass
class Assessment:
    status: str                 # PATCHED, VULNERABLE or UNKNOWN
    note: str                   # one sentence for the finding detail
    fixed: str | None = None    # first fixed version, when the source gives one
    source: str = "NVD"         # which database decided: "NVD" or "CVE.org"


def vulnerable(version: str, fix: str | None, source: str) -> Assessment:
    if fix:
        return Assessment(VULNERABLE, f"You run {version}; fixed in {fix} (per {source}). "
                                      f"Update to {fix} or later.", fix, source)
    return Assessment(VULNERABLE, f"You run {version}, which is inside a vulnerable range with no "
                                  f"fixed version given (per {source}).", None, source)


def patched(version: str, fix: str | None, source: str) -> Assessment:
    extra = f", newest fix {fix}" if fix else ""
    return Assessment(PATCHED, f"You run {version}, outside every vulnerable range "
                               f"(per {source}{extra}).", fix, source)


class NvdClient:
    def __init__(self, http: httpx.Client, cache_dir: Path, *, api_key: str | None = None,
                 max_lookups: int = MAX_LOOKUPS, ttl: float = CACHE_TTL,
                 url: str | None = None, sleep=None, clock=time.time):
        self.http = http
        self.cache_dir = Path(cache_dir)
        self.api_key = os.environ.get("NVD_API_KEY", "") if api_key is None else api_key
        self.max_lookups = max_lookups
        self.ttl = ttl
        self.url = url or os.environ.get("VIGIL_NVD_URL") or NVD_API_URL
        self.sleep = sleep or (lambda secs: time.sleep(secs))
        self.clock = clock
        self.lookups = 0
        self.over_budget = 0        # CVEs not looked up because the per-run budget was spent
        self._sent: deque[float] = deque()
        self.cveorg_url = os.environ.get("VIGIL_CVEORG_URL") or CVEORG_API_URL
        self._last_cveorg = 0.0

    def get(self, cve: str) -> dict | None:
        """The NVD record (`vulnerabilities[0].cve`) for one CVE, or None."""
        return self._cached(cve, f"{cve}.json", self._fetch)

    def get_cveorg(self, cve: str) -> dict | None:
        """The CVE.org (CVE JSON 5) record for one CVE, or None. Shares cache dir and budget."""
        return self._cached(cve, f"{cve}.cveorg.json", self._fetch_cveorg)

    def _cached(self, cve: str, filename: str, fetch) -> dict | None:
        if not _CVE_RE.match(cve or ""):
            return None
        path = self.cache_dir / filename
        cached = self._read_cache(path)
        if cached is not None and self.clock() - cached[0] < self.ttl:
            return cached[1]
        if self.lookups >= self.max_lookups:
            self.over_budget += 1
            return cached[1] if cached else None    # budget spent: stale beats nothing
        self.lookups += 1
        fresh = fetch(cve)
        if fresh is None:
            return cached[1] if cached else None
        self._write_cache(path, fresh)
        return fresh

    def _fetch(self, cve: str) -> dict | None:
        self._throttle()
        headers = {"apiKey": self.api_key} if self.api_key else {}
        try:
            resp = self.http.get(self.url, params={"cveId": cve}, headers=headers)
            resp.raise_for_status()
            vulns = resp.json().get("vulnerabilities") or []
            rec = vulns[0].get("cve") if vulns else None
        except (httpx.HTTPError, ValueError, AttributeError, IndexError, TypeError):
            return None
        return rec if isinstance(rec, dict) and rec.get("id") == cve else None

    def _fetch_cveorg(self, cve: str) -> dict | None:
        # CVE.org publishes no hard limit for reads; stay polite with one request a second.
        wait = self._last_cveorg + CVEORG_INTERVAL - self.clock()
        if self._last_cveorg and wait > 0:
            self.sleep(wait)
        self._last_cveorg = self.clock()
        try:
            resp = self.http.get(self.cveorg_url + cve)
            resp.raise_for_status()
            rec = resp.json()
            got = rec.get("cveMetadata", {}).get("cveId")
        except (httpx.HTTPError, ValueError, AttributeError, TypeError):
            return None
        return rec if isinstance(rec, dict) and got == cve else None

    def _throttle(self) -> None:
        limit = LIMIT_KEY if self.api_key else LIMIT_NO_KEY
        now = self.clock()
        while self._sent and now - self._sent[0] >= WINDOW:
            self._sent.popleft()
        if len(self._sent) >= limit:
            self.sleep(WINDOW - (now - self._sent[0]) + 0.5)
            self._sent.popleft()
        self._sent.append(self.clock())

    def _read_cache(self, path: Path) -> tuple[float, dict] | None:
        try:
            data = json.loads(path.read_text())
            return float(data["fetched_at"]), data["cve"]
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def _write_cache(self, path: Path, rec: dict) -> None:
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"fetched_at": self.clock(), "cve": rec}))
            tmp.replace(path)
        except OSError:
            pass    # no cache is fine; we just ask again next run


# -- deciding -----------------------------------------------------------------

def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def _cpe_fields(criteria: str) -> list[str]:
    # CPE 2.3 escapes literal colons as "\:"; split only on unescaped ones.
    return re.split(r"(?<!\\):", criteria or "")


def _name_matches(cpe_product: str, names: set[str]) -> bool:
    got = _norm(cpe_product)
    for want in names:
        if not got or not want:
            continue
        if got == want:
            return True
        if min(len(got), len(want)) >= 3 and (want in got or got in want):
            return True
    return False


def product_names(*products: str) -> set[str]:
    out: set[str] = set()
    for p in products:
        key = (p or "").strip().lower()
        out.add(_norm(key))
        for alias in PRODUCT_ALIASES.get(key, ()):
            out.add(_norm(alias))
    out.discard("")
    return out


def _ranges(rec: dict, vendors: set[str], names: set[str]) -> list[dict]:
    """Vulnerable cpeMatch entries for this vendor/product, from any configuration."""
    out = []
    for conf in rec.get("configurations") or []:
        for node in conf.get("nodes") or []:
            if node.get("negate"):
                continue
            for m in node.get("cpeMatch") or []:
                if not m.get("vulnerable"):
                    continue
                f = _cpe_fields(m.get("criteria", ""))
                if len(f) < 6 or f[2] not in ("a", "o", "h"):
                    continue
                if _norm(f[3]) not in vendors or not _name_matches(f[4], names):
                    continue
                out.append({**m, "_version": f[5]})
    return out


def assess(rec: dict | None, version: str, vendors: set[str], names: set[str]) -> Assessment:
    """Is `version` past the fix for every vulnerable range NVD lists for this product?"""
    if rec is None:
        return Assessment(UNKNOWN, "NVD could not be reached or returned no record, so the "
                                   "version could not be checked.")
    try:
        ranges = _ranges(rec, {_norm(v) for v in vendors}, names)
    except (AttributeError, TypeError):
        ranges = []
    if not ranges:
        return Assessment(UNKNOWN, "NVD lists no version range for this product yet, so the "
                                   "version could not be checked.")

    inside: list[str | None] = []   # fix version per range that contains `version`
    settled = True                  # every range is clearly past or clearly not reached
    fixes: list[str] = []
    for r in ranges:
        state, fix = _position(version, r)
        if fix:
            fixes.append(fix)
        if state == "inside":
            inside.append(fix)
        elif state not in ("above", "outside"):
            settled = False

    if inside:
        known = [f for f in inside if f]
        return vulnerable(version, max_version(known) if known else None, "NVD")
    if settled:
        return patched(version, max_version(fixes) if fixes else None, "NVD")
    return Assessment(UNKNOWN, f"You run {version}; NVD's version ranges for this product could "
                               "not be compared with it with certainty, so it is reported to be "
                               "on the safe side.")


def _position(version: str, r: dict) -> tuple[str, str | None]:
    """'inside', 'above' (past the fix), 'outside' (before a range's start) or 'unsure'.

    Being below an exact listed version is 'unsure': NVD's lists of exact
    versions are often incomplete, so it does not prove the version is safe.
    """
    end_ex, end_in = r.get("versionEndExcluding"), r.get("versionEndIncluding")
    start_in, start_ex = r.get("versionStartIncluding"), r.get("versionStartExcluding")
    exact = r.get("_version") if r.get("_version") not in ("*", "-", "", None) else None

    if not (end_ex or end_in or start_in or start_ex):
        if exact is None:
            return "inside", None           # every version is affected
        c = compare(version, exact.replace("\\", ""))
        if c is None:
            return "unsure", None
        return ("inside" if c == 0 else "above" if c > 0 else "unsure"), None

    fix = end_ex or None
    if start_in or start_ex:
        c = compare(version, start_in or start_ex)
        if c is None:
            return "unsure", fix
        if c < 0 or (start_ex and c == 0):
            return "outside", fix
    if end_ex:
        c = compare(version, end_ex)
        if c is None:
            return "unsure", fix
        return ("above" if c >= 0 else "inside"), fix
    if end_in:
        c = compare(version, end_in)
        if c is None:
            return "unsure", None
        return ("above" if c > 0 else "inside"), None
    return "inside", None                    # open-ended start with no end: no fix yet


def max_version(vs: list[str]) -> str:
    best = vs[0]
    for v in vs[1:]:
        if compare(v, best) == 1:
            best = v
    return best

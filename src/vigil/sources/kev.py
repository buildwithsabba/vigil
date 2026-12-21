"""Known Exploited Vulnerabilities in the products the organisation runs.

CISA's KEV catalog lists vulnerabilities that are being exploited in the
wild right now. We match it against the vendor/product list the user
declared in vigil.yaml, then enrich each match with its EPSS score (the
probability of exploitation in the next 30 days, from FIRST.org).
Only public feeds are read; nothing touches the organisation's systems.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone

import httpx

from ..config import Product
from ..models import Finding, Severity
from .base import Context

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_URL = "https://nvd.nist.gov/vuln/detail/"
EPSS_CHUNK = 100
RECENT = timedelta(days=30)


@dataclass
class _Epss:
    score: float
    percentile: float


class KevExposure:
    name = "kev-exposure"
    description = "Actively exploited CVEs (CISA KEV) in your declared products, with EPSS"

    def enabled(self, ctx: Context) -> bool:
        return bool(ctx.config.products)

    def collect(self, ctx: Context) -> list[Finding]:
        resp = ctx.http.get(KEV_URL)
        resp.raise_for_status()  # no KEV feed = nothing to say; let the runner record the error
        vulns = resp.json().get("vulnerabilities", [])
        today = datetime.now(timezone.utc).date()

        max_age = ctx.config.kev_max_age_days
        if max_age > 0:
            # Keep entries CISA added within the window. An entry with no readable date is
            # kept: better one extra alert than a silently dropped exploited CVE.
            cutoff = today - timedelta(days=max_age)
            vulns = [v for v in vulns
                     if (added := _parse_date(v.get("dateAdded"))) is None or added >= cutoff]

        matches: list[tuple[dict, Product]] = []
        for v in vulns:
            for p in ctx.config.products:
                if _matches(v, p):
                    matches.append((v, p))

        epss = _fetch_epss(ctx.http, sorted({v["cveID"] for v, _ in matches}))
        threshold = ctx.config.epss_threshold
        return [self._finding(v, p, epss.get(v["cveID"]), today, threshold) for v, p in matches]

    def _finding(self, v: dict, p: Product, e: _Epss | None, today: date, threshold: float) -> Finding:
        cve = v["cveID"]
        vendor, product = p.vendor.lower(), p.product.lower()
        added = _parse_date(v.get("dateAdded"))
        ransomware = str(v.get("knownRansomwareCampaignUse", "")).strip().lower() == "known"
        recent = added is not None and today - added <= RECENT

        if ransomware:
            severity, why = Severity.CRITICAL, "It is known to be used in ransomware campaigns."
        elif recent:
            severity, why = Severity.CRITICAL, "It was added to the catalog in the last 30 days."
        elif e is not None and e.score >= threshold:
            severity, why = (
                Severity.CRITICAL,
                f"Its EPSS score ({e.score:.0%}) is at or above your alert threshold "
                f"({threshold:.0%}).",
            )
        else:
            severity, why = Severity.HIGH, "It is being exploited in the wild."

        epss_txt = (f"EPSS {e.score:.1%} chance of exploitation in the next 30 days "
                    f"(percentile {e.percentile:.0%})." if e else "EPSS: n/a.")
        name = v.get("vulnerabilityName") or cve
        detail = (
            f"{cve} ({name}) affects {v.get('vendorProject', '')} {v.get('product', '')}, "
            f"which you declared you run as {vendor}:{product}. "
            f"CISA lists it as a Known Exploited Vulnerability (added {v.get('dateAdded', 'n/a')}). "
            f"{why} {epss_txt} "
            f"{(v.get('shortDescription') or '').strip()} "
            f"Required action: {(v.get('requiredAction') or 'apply vendor updates').strip()} "
            f"CISA due date for US federal agencies: {v.get('dueDate', 'n/a')}. "
            "If you run an affected version, patch or mitigate first, then check logs for signs "
            "of compromise since the vulnerability became public."
        )
        return Finding(
            source=self.name,
            key=f"{cve}:{vendor}:{product}",
            severity=severity,
            title=f"{cve} exploited in the wild: {v.get('vendorProject', vendor)} {v.get('product', product)}",
            asset=f"{vendor}:{product}",
            detail=re.sub(r"\s+", " ", detail).strip(),
            url=f"{NVD_URL}{cve}",
        )


# -- matching -----------------------------------------------------------------

def _norm(s: str) -> str:
    """Lowercase and drop punctuation/spaces: 'Fortinet, Inc.' -> 'fortinetinc'."""
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def _matches(v: dict, p: Product) -> bool:
    """Vendor must match exactly (normalised); product may be a substring either way."""
    if _norm(v.get("vendorProject", "")) != _norm(p.vendor):
        return False
    kev_prod, want = _norm(v.get("product", "")), _norm(p.product)
    if not kev_prod or not want:
        return False
    if kev_prod == want:
        return True
    # Very short names ("os", "ui") would match almost anything: require equality.
    if min(len(kev_prod), len(want)) < 3:
        return False
    return want in kev_prod or kev_prod in want


def _parse_date(raw: object) -> date | None:
    try:
        return date.fromisoformat(str(raw)[:10])
    except ValueError:
        return None


# -- EPSS ---------------------------------------------------------------------

def _fetch_epss(http: httpx.Client, cves: list[str]) -> dict[str, _Epss]:
    """Batch EPSS lookup. Failures are swallowed: KEV findings matter without EPSS."""
    out: dict[str, _Epss] = {}
    for i in range(0, len(cves), EPSS_CHUNK):
        chunk = cves[i:i + EPSS_CHUNK]
        try:
            resp = http.get(EPSS_URL, params={"cve": ",".join(chunk)})
            resp.raise_for_status()
            rows = resp.json().get("data", [])
        except (httpx.HTTPError, ValueError, AttributeError):
            continue
        for row in rows:
            try:
                out[row["cve"]] = _Epss(float(row["epss"]), float(row["percentile"]))
            except (KeyError, TypeError, ValueError):
                continue
    return out

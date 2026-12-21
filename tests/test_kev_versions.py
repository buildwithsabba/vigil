"""Version-aware KEV matching: patched / vulnerable / unknown paths, config parsing (offline)."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import respx

from vigil.config import Config, Product, load
from vigil.models import Severity
from vigil.nvd import CVEORG_API_URL, NVD_API_URL
from vigil.report import markdown
from vigil.runner import RunResult
from vigil.sources.base import Context
from vigil.sources.kev import EPSS_URL, KEV_URL, KevExposure

FIXTURES = Path(__file__).parent / "fixtures" / "nvd"
CVEORG_FIXTURES = Path(__file__).parent / "fixtures" / "cveorg"


def _vuln(cve, vendor="Google", product="Chromium", added="2026-12-16"):
    return {
        "cveID": cve, "vendorProject": vendor, "product": product,
        "vulnerabilityName": f"{vendor} {product} Out-of-Bounds Write Vulnerability",
        "dateAdded": added, "shortDescription": "Out of bounds write.",
        "requiredAction": "Apply mitigations per vendor instructions.", "dueDate": "2027-01-06",
        "knownRansomwareCampaignUse": "Unknown",
    }


def _nvd_side_effect(request):
    cve = request.url.params["cveId"]
    path = FIXTURES / f"{cve}.json"
    if not path.exists():
        return httpx.Response(404, text="<html>not found</html>")
    return httpx.Response(200, json=json.loads(path.read_text()))


def _cveorg_side_effect(request):
    cve = request.url.path.rsplit("/", 1)[-1]
    path = CVEORG_FIXTURES / f"{cve}.json"
    if not path.exists():
        return httpx.Response(404, json={"error": "CVE_RECORD_DNE"})
    return httpx.Response(200, json=json.loads(path.read_text()))


def _ctx(http, tmp_path, *products):
    cfg = Config("Acme", ["acme.com"], products=list(products), state_dir=tmp_path)
    return Context(config=cfg, domains=["acme.com"], http=http)


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    monkeypatch.setattr("vigil.nvd.time.sleep", lambda s: None)


@pytest.fixture
def http():
    with httpx.Client() as c:
        yield c


def _mock_feeds(*vulns):
    respx.get(KEV_URL).mock(return_value=httpx.Response(200, json={"vulnerabilities": list(vulns)}))
    respx.get(EPSS_URL).mock(return_value=httpx.Response(200, json={"data": []}))
    respx.get(url__startswith=CVEORG_API_URL).mock(side_effect=_cveorg_side_effect)
    return respx.get(NVD_API_URL).mock(side_effect=_nvd_side_effect)


@respx.mock
def test_chrome_159_skips_cve_2024_3157(http, tmp_path):
    nvd = _mock_feeds(_vuln("CVE-2024-3157"))
    src = KevExposure()
    found = src.collect(_ctx(http, tmp_path, Product("google", "chromium", "159.0.8154.112")))
    assert found == []
    assert nvd.call_count == 1
    assert src.notes == ["1 KEV match(es) skipped: fixed in your version (CVE-2024-3157)."]
    assert (tmp_path / "nvd-cache" / "CVE-2024-3157.json").exists()


@respx.mock
def test_old_chrome_is_reported_with_fix(http, tmp_path):
    _mock_feeds(_vuln("CVE-2024-3157"))
    found = KevExposure().collect(_ctx(http, tmp_path, Product("google", "chromium", "122.0.6261.94")))
    assert len(found) == 1
    f = found[0]
    assert f.severity == Severity.CRITICAL          # added in the last 30 days, as before
    assert "You run 122.0.6261.94; fixed in 123.0.6312.122 (per NVD)" in f.detail
    assert f.key == "CVE-2024-3157:google:chromium"


@respx.mock
def test_unknown_nvd_record_fails_safe(http, tmp_path):
    _mock_feeds(_vuln("CVE-2026-99999"), _vuln("CVE-2026-11111"))   # no ranges; 404
    found = KevExposure().collect(_ctx(http, tmp_path, Product("google", "chromium", "159.0.8154.112")))
    assert len(found) == 2
    by = {f.key.split(":")[0]: f for f in found}
    assert "NVD lists no version range" in by["CVE-2026-99999"].detail
    assert "CVE.org could not be reached" in by["CVE-2026-99999"].detail
    assert "NVD could not be reached" in by["CVE-2026-11111"].detail


@respx.mock
def test_nvd_down_fails_safe(http, tmp_path):
    respx.get(KEV_URL).mock(return_value=httpx.Response(200, json={"vulnerabilities": [_vuln("CVE-2024-3157")]}))
    respx.get(EPSS_URL).mock(return_value=httpx.Response(200, json={"data": []}))
    respx.get(NVD_API_URL).mock(side_effect=httpx.ConnectError("down"))
    respx.get(url__startswith=CVEORG_API_URL).mock(side_effect=httpx.ConnectError("down"))
    found = KevExposure().collect(_ctx(http, tmp_path, Product("google", "chromium", "159.0.8154.112")))
    assert len(found) == 1 and "could not be checked" in found[0].detail


@respx.mock
@pytest.mark.parametrize("version, reported", [("159.0.8154.112", False), ("123.0.6312.86", True)])
def test_cveorg_fallback_when_nvd_404(http, tmp_path, version, reported):
    respx.get(KEV_URL).mock(return_value=httpx.Response(200, json={"vulnerabilities": [_vuln("CVE-2024-3157")]}))
    respx.get(EPSS_URL).mock(return_value=httpx.Response(200, json={"data": []}))
    respx.get(NVD_API_URL).mock(return_value=httpx.Response(404, text="<html>gone</html>"))
    org = respx.get(url__startswith=CVEORG_API_URL).mock(side_effect=_cveorg_side_effect)
    src = KevExposure()
    found = src.collect(_ctx(http, tmp_path, Product("google", "chromium", version)))
    assert org.call_count == 1
    assert (tmp_path / "nvd-cache" / "CVE-2024-3157.cveorg.json").exists()
    if reported:
        assert len(found) == 1
        assert "fixed in 123.0.6312.122 (per CVE.org)" in found[0].detail
    else:
        assert found == [] and "fixed in your version" in src.notes[0]


@respx.mock
def test_no_version_means_no_nvd_call_and_same_detail(http, tmp_path):
    nvd = _mock_feeds(_vuln("CVE-2024-3157"))
    found = KevExposure().collect(_ctx(http, tmp_path, Product("google", "chromium")))
    assert len(found) == 1
    assert nvd.call_count == 0
    assert "Version check" not in found[0].detail


@respx.mock
def test_auto_detection_used(http, tmp_path):
    _mock_feeds(_vuln("CVE-2024-3157"))
    calls = []

    def fake_detect(vendor, product):
        calls.append((vendor, product))
        return "159.0.8154.112"

    src = KevExposure(detect=fake_detect)
    assert src.collect(_ctx(http, tmp_path, Product("google", "chromium", "auto"))) == []
    assert calls == [("google", "chromium")]


@respx.mock
def test_auto_detection_failure_fails_safe(http, tmp_path):
    nvd = _mock_feeds(_vuln("CVE-2024-3157"))
    found = KevExposure(detect=lambda v, p: None).collect(
        _ctx(http, tmp_path, Product("google", "chromium", "auto")))
    assert len(found) == 1
    assert "could not detect the installed version" in found[0].detail
    assert nvd.call_count == 0


@respx.mock
@pytest.mark.parametrize("version, reported", [("14.2", True), ("13.6.4", False), ("26.2", False)])
def test_macos_ranges_through_kev(http, tmp_path, version, reported):
    _mock_feeds(_vuln("CVE-2024-23222", vendor="Apple", product="macOS"))
    found = KevExposure().collect(_ctx(http, tmp_path, Product("apple", "macos", version)))
    assert bool(found) is reported
    if reported:
        assert "fixed in 14.3 (per NVD)" in found[0].detail


@respx.mock
def test_budget_note(http, tmp_path):
    from vigil.nvd import NvdClient
    vulns = [_vuln(f"CVE-2026-{i:05d}") for i in range(3)]
    _mock_feeds(*vulns)
    src = KevExposure(nvd_client=NvdClient(http, tmp_path / "c", api_key="", max_lookups=1))
    found = src.collect(_ctx(http, tmp_path, Product("google", "chromium", "159.0")))
    assert len(found) == 3
    assert any("Version lookup limit reached: 3" in n for n in src.notes)


def test_report_shows_notes():
    r = RunResult(domains=["acme.com"], notes=["kev-exposure: 2 KEV match(es) skipped: fixed in your version"])
    assert "_kev-exposure: 2 KEV match(es) skipped" in markdown("Acme", r)


# -- config -------------------------------------------------------------------

BASE = "organization: Acme\ndomains: [acme.com]\n"


def test_config_version_parsing(tmp_path):
    p = tmp_path / "v.yaml"
    p.write_text(BASE + """products:
  - {vendor: Google, product: Chromium, version: auto}
  - {vendor: apple, product: macos, version: AUTO}
  - {vendor: fortinet, product: fortios, version: "7.4.3"}
  - {vendor: acme, product: widget, version: 14.4}
  - {vendor: microsoft, product: exchange server}
""")
    prods = load(p).products
    assert [(x.vendor, x.product, x.version) for x in prods] == [
        ("google", "chromium", "auto"),
        ("apple", "macos", "auto"),
        ("fortinet", "fortios", "7.4.3"),
        ("acme", "widget", "14.4"),
        ("microsoft", "exchange server", ""),
    ]


@pytest.mark.parametrize("entry", [
    "{vendor: a, product: b, version: [1, 2]}",
    "{vendor: a, product: b, version: true}",
    "{vendor: a}",
])
def test_config_rejects_bad_products(tmp_path, entry):
    p = tmp_path / "v.yaml"
    p.write_text(BASE + f"products:\n  - {entry}\n")
    with pytest.raises(ValueError, match="product"):
        load(p)

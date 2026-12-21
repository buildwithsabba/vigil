"""CVE.org (CVE JSON 5) fallback: parsing affected[] and deciding (offline)."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import respx

from vigil.cveorg import assess
from vigil.nvd import CVEORG_API_URL, PATCHED, UNKNOWN, VULNERABLE, NvdClient, product_names

FIXTURES = Path(__file__).parent / "fixtures" / "cveorg"


def record(cve: str) -> dict:
    return json.loads((FIXTURES / f"{cve}.json").read_text())


CHROME = ({"google"}, product_names("chromium", "Chromium"))
MACOS = ({"apple"}, product_names("macos", "macOS"))


def _rec(*blocks, adp=None):
    rec = {"cveMetadata": {"cveId": "CVE-2000-0001"}, "containers": {"cna": {"affected": list(blocks)}}}
    if adp:
        rec["containers"]["adp"] = [{"affected": adp}]
    return rec


# -- the real CVE-2024-3157 record (Chrome writes the fix in both version and lessThan)

def test_real_chrome_record_patched():
    a = assess(record("CVE-2024-3157"), "159.0.8154.112", *CHROME)
    assert a.status == PATCHED and a.source == "CVE.org"
    assert "per CVE.org" in a.note


def test_real_chrome_record_vulnerable():
    a = assess(record("CVE-2024-3157"), "123.0.6312.86", *CHROME)
    assert a.status == VULNERABLE and a.fixed == "123.0.6312.122"
    assert "fixed in 123.0.6312.122 (per CVE.org)" in a.note


def test_real_chrome_record_at_fix():
    assert assess(record("CVE-2024-3157"), "123.0.6312.122", *CHROME).status == PATCHED


# -- multiple ranges ----------------------------------------------------------

@pytest.mark.parametrize("version, status, fix", [
    ("12.7.2", VULNERABLE, "12.7.3"),
    ("12.7.3", PATCHED, None),
    ("13.6.3", VULNERABLE, "13.6.4"),
    ("13.6.4", PATCHED, None),
    ("14.2.1", VULNERABLE, "14.3"),
    ("26.2", PATCHED, None),
])
def test_macos_multi_range(version, status, fix):
    a = assess(record("CVE-2024-23222"), version, *MACOS)
    assert a.status == status
    if fix:
        assert a.fixed == fix


def test_safari_from_cna_and_adp_cpes():
    names = product_names("safari")
    assert assess(record("CVE-2024-23222"), "17.2", {"apple"}, names).status == VULNERABLE
    assert assess(record("CVE-2024-23222"), "26.0", {"apple"}, names).status == PATCHED
    # ADP block alone, matched through its cpes[] although the product name differs.
    adp_only = _rec(adp=[{"vendor": "apple", "product": "Apple Safari browser",
                          "cpes": ["cpe:2.3:a:apple:safari:*:*:*:*:*:*:*:*"],
                          "versions": [{"version": "0", "lessThan": "17.3", "status": "affected"}]}])
    assert assess(adp_only, "17.2", {"apple"}, product_names("safari")).status == VULNERABLE


# -- schema corners -----------------------------------------------------------

def test_exact_affected_with_default_unaffected():
    rec = _rec({"vendor": "Google", "product": "Chrome", "defaultStatus": "unaffected",
                "versions": [{"version": "120.0", "status": "affected"}]})
    assert assess(rec, "120.0", *CHROME).status == VULNERABLE
    assert assess(rec, "121.0", *CHROME).status == PATCHED


def test_exact_affected_without_default_is_unknown():
    rec = _rec({"vendor": "Google", "product": "Chrome",
                "versions": [{"version": "120.0", "status": "affected"}]})
    assert assess(rec, "121.0", *CHROME).status == UNKNOWN


def test_default_affected_and_unaffected_entry():
    rec = _rec({"vendor": "Google", "product": "Chrome", "defaultStatus": "affected",
                "versions": [{"version": "130.0", "lessThan": "999", "status": "unaffected"}]})
    assert assess(rec, "131.0", *CHROME).status == PATCHED
    assert assess(rec, "129.0", *CHROME).status == VULNERABLE


def test_less_than_or_equal():
    rec = _rec({"vendor": "Google", "product": "Chrome",
                "versions": [{"version": "0", "lessThanOrEqual": "120.0", "status": "affected"}]})
    assert assess(rec, "120.0", *CHROME).status == VULNERABLE
    assert assess(rec, "120.0.1", *CHROME).status == PATCHED


def test_range_start_respected():
    rec = _rec({"vendor": "Google", "product": "Chrome",
                "versions": [{"version": "100.0", "lessThan": "110.0", "status": "affected"}]})
    assert assess(rec, "99.0", *CHROME).status == PATCHED      # before the range
    assert assess(rec, "105.0", *CHROME).status == VULNERABLE


def test_wildcards_and_garbage_are_unsure():
    rec = _rec({"vendor": "Google", "product": "Chrome",
                "versions": [{"version": "14.0", "lessThan": "14.*", "status": "affected"}]})
    assert assess(rec, "14.2", *CHROME).status == UNKNOWN
    rec = _rec({"vendor": "Google", "product": "Chrome",
                "versions": [{"version": "0", "lessThan": "123.0", "status": "affected"}]})
    assert assess(rec, "123.0-beta", *CHROME).status == UNKNOWN


def test_no_match_or_no_versions_is_unknown():
    assert assess(record("CVE-2024-3157"), "1.0", {"mozilla"}, product_names("firefox")).status == UNKNOWN
    rec = _rec({"vendor": "Google", "product": "Chrome", "versions": []})
    assert assess(rec, "1.0", *CHROME).status == UNKNOWN
    assert assess(None, "1.0", *CHROME).status == UNKNOWN
    assert assess({"containers": "nonsense"}, "1.0", *CHROME).status == UNKNOWN


# -- client -------------------------------------------------------------------

@respx.mock
def test_client_fetches_caches_and_validates(tmp_path):
    route = respx.get(CVEORG_API_URL + "CVE-2024-3157").mock(
        return_value=httpx.Response(200, json=record("CVE-2024-3157")))
    slept = []
    with httpx.Client() as http:
        c = NvdClient(http, tmp_path, api_key="", sleep=slept.append)
        assert c.get_cveorg("CVE-2024-3157")["cveMetadata"]["cveId"] == "CVE-2024-3157"
        assert c.get_cveorg("CVE-2024-3157") is not None          # cache hit
        assert c.get_cveorg("../etc/passwd") is None
    assert route.call_count == 1 and c.lookups == 1
    assert (tmp_path / "CVE-2024-3157.cveorg.json").exists()
    assert not (tmp_path / "CVE-2024-3157.json").exists()          # NVD cache untouched


@respx.mock
def test_client_wrong_record_or_error(tmp_path):
    respx.get(CVEORG_API_URL + "CVE-2024-3157").mock(
        return_value=httpx.Response(200, json={"cveMetadata": {"cveId": "CVE-1999-0001"}}))
    respx.get(CVEORG_API_URL + "CVE-2024-0002").mock(return_value=httpx.Response(404, json={}))
    with httpx.Client() as http:
        c = NvdClient(http, tmp_path, api_key="", sleep=lambda s: None)
        assert c.get_cveorg("CVE-2024-3157") is None
        assert c.get_cveorg("CVE-2024-0002") is None


@respx.mock
def test_client_paces_cveorg(tmp_path):
    respx.get(url__startswith=CVEORG_API_URL).mock(return_value=httpx.Response(404))
    t = [1000.0]
    slept = []

    def sleep(s):
        slept.append(s)
        t[0] += s

    with httpx.Client() as http:
        c = NvdClient(http, tmp_path, api_key="", sleep=sleep, clock=lambda: t[0])
        for i in range(3):
            c.get_cveorg(f"CVE-2024-000{i}")
    assert len(slept) == 2 and all(s <= 1.0 for s in slept)

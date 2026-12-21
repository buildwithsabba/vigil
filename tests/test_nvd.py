"""NVD fixed-version lookups: parsing, decisions, cache, budget and rate limit (offline)."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import respx

from vigil import nvd
from vigil.nvd import NVD_API_URL, PATCHED, UNKNOWN, VULNERABLE, NvdClient, assess, product_names

FIXTURES = Path(__file__).parent / "fixtures" / "nvd"


def fixture(cve: str) -> dict:
    return json.loads((FIXTURES / f"{cve}.json").read_text())


def record(cve: str) -> dict:
    return fixture(cve)["vulnerabilities"][0]["cve"]


CHROME = ({"google"}, product_names("chromium", "Chromium"))
MACOS = ({"apple"}, product_names("macos", "macOS"))


# -- assess -------------------------------------------------------------------

def test_chrome_159_is_patched_for_cve_2024_3157():
    a = assess(record("CVE-2024-3157"), "159.0.8154.112", *CHROME)
    assert a.status == PATCHED
    assert a.fixed == "123.0.6312.122"


def test_chrome_before_fix_is_vulnerable():
    a = assess(record("CVE-2024-3157"), "123.0.6312.86", *CHROME)
    assert a.status == VULNERABLE
    assert a.fixed == "123.0.6312.122"
    assert a.note.startswith("You run 123.0.6312.86; fixed in 123.0.6312.122 (per NVD)")


def test_exactly_the_fix_is_patched():
    assert assess(record("CVE-2024-3157"), "123.0.6312.122", *CHROME).status == PATCHED


def test_other_vendor_entries_are_ignored():
    # The Fedora CPE in the same record must not affect the Chrome decision,
    # and a product NVD does not list for this CVE gives no usable range.
    a = assess(record("CVE-2024-3157"), "1.0", {"mozilla"}, product_names("firefox"))
    assert a.status == UNKNOWN


@pytest.mark.parametrize("version, status", [
    ("12.7.2", VULNERABLE),     # inside the Monterey range
    ("12.7.3", PATCHED),        # at the Monterey fix, but...
    ("13.6.3", VULNERABLE),
    ("13.6.4", PATCHED),
    ("14.2.1", VULNERABLE),
    ("14.3", PATCHED),
    ("26.2", PATCHED),          # newer than every range
])
def test_macos_multiple_ranges(version, status):
    assert assess(record("CVE-2024-23222"), version, *MACOS).status == status


def test_macos_between_ranges_is_not_inside_any():
    # 12.7.3 is past the first fix and below the start of the others: patched.
    a = assess(record("CVE-2024-23222"), "12.7.3", *MACOS)
    assert a.status == PATCHED


def test_safari_in_same_record():
    a = assess(record("CVE-2024-23222"), "17.2", {"apple"}, product_names("safari"))
    assert a.status == VULNERABLE and a.fixed == "17.3"


def test_no_configurations_is_unknown():
    a = assess(record("CVE-2026-99999"), "159.0.8154.112", *CHROME)
    assert a.status == UNKNOWN
    assert "could not be checked" in a.note


def test_no_record_is_unknown():
    assert assess(None, "1.0", *CHROME).status == UNKNOWN


def test_garbage_record_is_unknown():
    assert assess({"configurations": "nonsense"}, "1.0", *CHROME).status == UNKNOWN


def _rec(*matches):
    return {"id": "CVE-2000-0001", "configurations": [{"nodes": [{"cpeMatch": list(matches)}]}]}


def test_unparseable_version_fails_safe():
    rec = _rec({"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*",
                "versionEndExcluding": "123.0.6312.122"})
    a = assess(rec, "123.0-beta", *CHROME)
    assert a.status == UNKNOWN


def test_open_range_without_fix_is_vulnerable():
    rec = _rec({"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*"})
    a = assess(rec, "159.0", *CHROME)
    assert a.status == VULNERABLE and a.fixed is None


def test_end_including():
    rec = _rec({"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*",
                "versionEndIncluding": "120.0"})
    assert assess(rec, "120.0", *CHROME).status == VULNERABLE
    assert assess(rec, "120.0.1", *CHROME).status == PATCHED


def test_exact_version_entries():
    rec = _rec({"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:120.0:*:*:*:*:*:*:*"})
    assert assess(rec, "120.0", *CHROME).status == VULNERABLE
    assert assess(rec, "121.0", *CHROME).status == PATCHED
    assert assess(rec, "119.0", *CHROME).status == UNKNOWN   # below a listed version: not sure


def test_non_vulnerable_entries_are_ignored():
    rec = _rec({"vulnerable": False, "criteria": "cpe:2.3:o:apple:macos:*:*:*:*:*:*:*:*"},
               {"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*",
                "versionEndExcluding": "100.0"})
    assert assess(rec, "101.0", *CHROME).status == PATCHED


def test_vulnerable_in_one_range_wins():
    rec = _rec({"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*",
                "versionEndExcluding": "100.0"},
               {"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*",
                "versionStartIncluding": "150.0", "versionEndExcluding": "160.0"})
    a = assess(rec, "159.0", *CHROME)
    assert a.status == VULNERABLE and a.fixed == "160.0"


def test_product_aliases():
    assert "chrome" in product_names("chromium")
    assert "macosx" in product_names("macos")


# -- client: cache, budget, rate limit ----------------------------------------

class FakeClock:
    def __init__(self, t=1_000_000.0):
        self.t = t
        self.slept: list[float] = []

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.slept.append(s)
        self.t += s


@pytest.fixture
def http():
    with httpx.Client() as c:
        yield c


@respx.mock
def test_client_fetches_and_caches(http, tmp_path):
    route = respx.get(NVD_API_URL).mock(return_value=httpx.Response(200, json=fixture("CVE-2024-3157")))
    clock = FakeClock()
    c = NvdClient(http, tmp_path, api_key="", sleep=clock.sleep, clock=clock)
    rec = c.get("CVE-2024-3157")
    assert rec["id"] == "CVE-2024-3157"
    assert route.calls.last.request.url.params["cveId"] == "CVE-2024-3157"
    assert "apiKey" not in route.calls.last.request.headers
    assert (tmp_path / "CVE-2024-3157.json").exists()

    # Second client, same day: served from disk, no request.
    c2 = NvdClient(http, tmp_path, api_key="", sleep=clock.sleep, clock=clock)
    assert c2.get("CVE-2024-3157")["id"] == "CVE-2024-3157"
    assert route.call_count == 1


@respx.mock
def test_cache_expires_after_ttl(http, tmp_path):
    route = respx.get(NVD_API_URL).mock(return_value=httpx.Response(200, json=fixture("CVE-2024-3157")))
    clock = FakeClock()
    NvdClient(http, tmp_path, api_key="", sleep=clock.sleep, clock=clock).get("CVE-2024-3157")
    clock.t += nvd.CACHE_TTL - 60
    NvdClient(http, tmp_path, api_key="", sleep=clock.sleep, clock=clock).get("CVE-2024-3157")
    assert route.call_count == 1
    clock.t += 120
    NvdClient(http, tmp_path, api_key="", sleep=clock.sleep, clock=clock).get("CVE-2024-3157")
    assert route.call_count == 2


@respx.mock
def test_stale_cache_used_when_nvd_is_down(http, tmp_path):
    clock = FakeClock()
    respx.get(NVD_API_URL).mock(return_value=httpx.Response(200, json=fixture("CVE-2024-3157")))
    NvdClient(http, tmp_path, api_key="", sleep=clock.sleep, clock=clock).get("CVE-2024-3157")
    clock.t += nvd.CACHE_TTL * 2
    respx.get(NVD_API_URL).mock(return_value=httpx.Response(503))
    rec = NvdClient(http, tmp_path, api_key="", sleep=clock.sleep, clock=clock).get("CVE-2024-3157")
    assert rec is not None and rec["id"] == "CVE-2024-3157"


@respx.mock
@pytest.mark.parametrize("resp", [
    httpx.Response(404, text="<html>not here</html>"),
    httpx.Response(200, text="<html>not json</html>"),
    httpx.Response(200, json={"vulnerabilities": []}),
    httpx.Response(200, json={"vulnerabilities": [{"cve": {"id": "CVE-1999-0001"}}]}),  # wrong id
])
def test_bad_responses_return_none(http, tmp_path, resp):
    respx.get(NVD_API_URL).mock(return_value=resp)
    clock = FakeClock()
    assert NvdClient(http, tmp_path, api_key="", sleep=clock.sleep, clock=clock).get("CVE-2024-3157") is None
    assert not (tmp_path / "CVE-2024-3157.json").exists()


@respx.mock
def test_network_error_returns_none(http, tmp_path):
    respx.get(NVD_API_URL).mock(side_effect=httpx.ConnectError("down"))
    clock = FakeClock()
    assert NvdClient(http, tmp_path, api_key="", sleep=clock.sleep, clock=clock).get("CVE-2024-3157") is None


def test_invalid_cve_id_is_not_requested(http, tmp_path):
    c = NvdClient(http, tmp_path, api_key="")
    assert c.get("../../etc/passwd") is None
    assert c.lookups == 0


@respx.mock
def test_budget_caps_lookups(http, tmp_path):
    route = respx.get(NVD_API_URL).mock(return_value=httpx.Response(200, json={"vulnerabilities": []}))
    clock = FakeClock()
    c = NvdClient(http, tmp_path, api_key="", max_lookups=3, sleep=clock.sleep, clock=clock)
    for i in range(5):
        c.get(f"CVE-2024-{i:04d}")
    assert route.call_count == 3
    assert c.over_budget == 2


@respx.mock
def test_rate_limit_without_key(http, tmp_path):
    respx.get(NVD_API_URL).mock(return_value=httpx.Response(200, json={"vulnerabilities": []}))
    clock = FakeClock()
    c = NvdClient(http, tmp_path, api_key="", sleep=clock.sleep, clock=clock)
    for i in range(11):
        c.get(f"CVE-2024-{i:04d}")
    # 5 requests per rolling 30 s: the 6th and the 11th each wait for the window.
    assert len(clock.slept) == 2
    assert clock.slept[0] >= nvd.WINDOW


@respx.mock
def test_api_key_header_and_higher_limit(http, tmp_path, monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "k-123")
    route = respx.get(NVD_API_URL).mock(return_value=httpx.Response(200, json={"vulnerabilities": []}))
    clock = FakeClock()
    c = NvdClient(http, tmp_path, sleep=clock.sleep, clock=clock)
    for i in range(10):
        c.get(f"CVE-2024-{i:04d}")
    assert route.calls.last.request.headers["apiKey"] == "k-123"
    assert clock.slept == []

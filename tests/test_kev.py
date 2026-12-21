"""Offline tests for the CISA KEV + EPSS source (HTTP mocked with respx)."""

from __future__ import annotations

from datetime import date, timedelta

import httpx
import pytest
import respx

from vigil.config import Config, Product
from vigil.models import Severity
from vigil.sources.base import Context
from vigil.sources.kev import EPSS_URL, KEV_URL, KevExposure

OLD = "2021-01-01"


def _vuln(cve, vendor, product, added=OLD, ransomware="Unknown"):
    return {
        "cveID": cve, "vendorProject": vendor, "product": product,
        "vulnerabilityName": f"{vendor} {product} RCE", "dateAdded": added,
        "shortDescription": "Remote code execution.", "requiredAction": "Apply mitigations per vendor instructions.",
        "dueDate": "2021-01-15", "knownRansomwareCampaignUse": ransomware,
    }


CATALOG = {"vulnerabilities": [
    _vuln("CVE-2021-0001", "Microsoft", "Exchange Server"),
    _vuln("CVE-2021-0002", "Fortinet", "FortiOS", ransomware="Known"),
    _vuln("CVE-2021-0003", "Ivanti", "Connect Secure", added=(date.today() - timedelta(days=3)).isoformat()),
    _vuln("CVE-2021-0004", "Microsoft", "Windows"),         # not declared
    _vuln("CVE-2021-0005", "Exchange Corp", "Exchange"),    # vendor differs
]}


@pytest.fixture
def ctx():
    cfg = Config(
        organization="Acme", domains=["acme.com"],
        products=[Product("microsoft", "exchange"), Product("fortinet", "fortios"),
                  Product("ivanti", "connect secure")],
    )
    with httpx.Client() as http:
        yield Context(config=cfg, domains=["acme.com"], http=http)


def _by_cve(findings):
    return {f.key.split(":")[0]: f for f in findings}


@respx.mock
def test_matching_severity_and_fields(ctx):
    respx.get(KEV_URL).mock(return_value=httpx.Response(200, json=CATALOG))
    epss = respx.get(EPSS_URL).mock(return_value=httpx.Response(200, json={"data": [
        {"cve": "CVE-2021-0001", "epss": "0.05", "percentile": "0.40"},   # below default threshold 0.1
    ]}))
    found = _by_cve(KevExposure().collect(ctx))

    assert set(found) == {"CVE-2021-0001", "CVE-2021-0002", "CVE-2021-0003"}
    assert found["CVE-2021-0001"].severity == Severity.HIGH        # old, no ransomware, low EPSS
    assert found["CVE-2021-0002"].severity == Severity.CRITICAL    # ransomware
    assert found["CVE-2021-0003"].severity == Severity.CRITICAL    # added 3 days ago

    f = found["CVE-2021-0001"]
    assert f.key == "CVE-2021-0001:microsoft:exchange"
    assert f.asset == "microsoft:exchange"      # exactly the declared product, so runner keeps it
    assert f.url == "https://nvd.nist.gov/vuln/detail/CVE-2021-0001"
    assert "5.0%" in f.detail and "Apply mitigations" in f.detail and "2021-01-15" in f.detail
    assert "EPSS: n/a" in found["CVE-2021-0002"].detail

    # One batched EPSS call containing all matched CVEs.
    assert epss.call_count == 1
    sent = epss.calls.last.request.url.params["cve"].split(",")
    assert sorted(sent) == ["CVE-2021-0001", "CVE-2021-0002", "CVE-2021-0003"]


@respx.mock
def test_epss_above_threshold_bumps_high_to_critical(ctx):
    # An old, non-ransomware CVE is HIGH by default, but a high EPSS score
    # (>= config.epss_threshold) raises it to CRITICAL.
    respx.get(KEV_URL).mock(return_value=httpx.Response(200, json={"vulnerabilities": [
        _vuln("CVE-2021-0001", "Microsoft", "Exchange Server"),
    ]}))
    respx.get(EPSS_URL).mock(return_value=httpx.Response(200, json={"data": [
        {"cve": "CVE-2021-0001", "epss": "0.80", "percentile": "0.99"},
    ]}))
    f = KevExposure().collect(ctx)[0]
    assert f.severity == Severity.CRITICAL
    assert "threshold" in f.detail.lower()


@respx.mock
def test_epss_failure_still_returns_findings(ctx):
    respx.get(KEV_URL).mock(return_value=httpx.Response(200, json=CATALOG))
    respx.get(EPSS_URL).mock(side_effect=httpx.ConnectError("down"))
    found = KevExposure().collect(ctx)
    assert len(found) == 3
    assert all("EPSS: n/a" in f.detail for f in found)


@respx.mock
def test_epss_bad_status_still_returns_findings(ctx):
    respx.get(KEV_URL).mock(return_value=httpx.Response(200, json=CATALOG))
    respx.get(EPSS_URL).mock(return_value=httpx.Response(503))
    assert len(KevExposure().collect(ctx)) == 3


@respx.mock
def test_epss_chunked_by_100():
    vulns = [_vuln(f"CVE-2020-{i:04d}", "Acme", "Widget") for i in range(250)]
    respx.get(KEV_URL).mock(return_value=httpx.Response(200, json={"vulnerabilities": vulns}))
    epss = respx.get(EPSS_URL).mock(return_value=httpx.Response(200, json={"data": []}))
    cfg = Config("Acme", ["acme.com"], products=[Product("acme", "widget")])
    with httpx.Client() as http:
        found = KevExposure().collect(Context(config=cfg, domains=["acme.com"], http=http))
    assert len(found) == 250
    assert epss.call_count == 3
    assert all(len(c.request.url.params["cve"].split(",")) <= 100 for c in epss.calls)


@respx.mock
def test_kev_download_failure_raises(ctx):
    respx.get(KEV_URL).mock(return_value=httpx.Response(500))
    with pytest.raises(httpx.HTTPStatusError):
        KevExposure().collect(ctx)


@respx.mock
def test_product_substring_both_ways():
    # Declared name longer than KEV's ("FortiOS" inside "fortios ssl vpn").
    respx.get(KEV_URL).mock(return_value=httpx.Response(200, json=CATALOG))
    respx.get(EPSS_URL).mock(return_value=httpx.Response(200, json={"data": []}))
    cfg = Config("Acme", ["acme.com"], products=[Product("fortinet", "fortios ssl vpn")])
    with httpx.Client() as http:
        found = KevExposure().collect(Context(config=cfg, domains=["acme.com"], http=http))
    assert [f.asset for f in found] == ["fortinet:fortios ssl vpn"]


def test_enabled_needs_products():
    with httpx.Client() as http:
        on = Context(config=Config("A", ["a.com"], products=[Product("x", "y")]), domains=["a.com"], http=http)
        off = Context(config=Config("A", ["a.com"]), domains=["a.com"], http=http)
        assert KevExposure().enabled(on)
        assert not KevExposure().enabled(off)


@respx.mock
def test_max_age_keeps_only_recent_entries(ctx):
    ctx.config.kev_max_age_days = 30
    respx.get(KEV_URL).mock(return_value=httpx.Response(200, json=CATALOG))
    respx.get(EPSS_URL).mock(return_value=httpx.Response(200, json={"data": []}))
    found = _by_cve(KevExposure().collect(ctx))
    assert set(found) == {"CVE-2021-0003"}          # added 3 days ago; 2021 entries dropped


@respx.mock
def test_max_age_zero_means_no_limit(ctx):
    ctx.config.kev_max_age_days = 0
    respx.get(KEV_URL).mock(return_value=httpx.Response(200, json=CATALOG))
    respx.get(EPSS_URL).mock(return_value=httpx.Response(200, json={"data": []}))
    assert set(_by_cve(KevExposure().collect(ctx))) == {"CVE-2021-0001", "CVE-2021-0002", "CVE-2021-0003"}


@respx.mock
def test_max_age_keeps_entries_without_a_date(ctx):
    ctx.config.kev_max_age_days = 7
    catalog = {"vulnerabilities": [_vuln("CVE-2021-0001", "Microsoft", "Exchange Server", added="")]}
    respx.get(KEV_URL).mock(return_value=httpx.Response(200, json=catalog))
    respx.get(EPSS_URL).mock(return_value=httpx.Response(200, json={"data": []}))
    assert set(_by_cve(KevExposure().collect(ctx))) == {"CVE-2021-0001"}


def test_config_parses_and_validates_max_age(tmp_path):
    from vigil.config import load
    base = "organization: Acme\ndomains: [acme.com]\n"
    p = tmp_path / "v.yaml"
    p.write_text(base)
    assert load(p).kev_max_age_days == 0
    p.write_text(base + "kev_max_age_days: 30\n")
    assert load(p).kev_max_age_days == 30
    for bad in ("-1", "soon"):
        p.write_text(base + f"kev_max_age_days: {bad}\n")
        with pytest.raises(ValueError, match="kev_max_age_days"):
            load(p)

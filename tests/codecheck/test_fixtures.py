"""Composite fixture apps: the vulnerable ones match the golden results, the fixed ones
come back clean, all within the time budget and without touching the network."""

import json
import time
from pathlib import Path

import pytest

from vigil.codecheck import Options, check

from .helpers import FIXTURE_OSV, FIXTURES, copy_fixture, make_osv_db

GOLDEN = FIXTURES / "golden.json"
APPS = ["vibe-shop-vulnerable", "vibe-shop-fixed", "py-saas-vulnerable", "py-saas-fixed"]


def summary(res) -> list[dict]:
    return sorted(({"rule": cf.rule.id, "path": cf.path, "urgency": cf.urgency,
                    "confidence": cf.confidence} for cf in res.findings),
                  key=lambda d: (d["rule"], d["path"]))


@pytest.fixture(scope="module")
def results(tmp_path_factory):
    base = tmp_path_factory.mktemp("apps")
    db = make_osv_db(base / "osv.db", FIXTURE_OSV)
    out, started = {}, time.perf_counter()
    for name in APPS:
        root = copy_fixture(name, base)
        out[name] = check(root, Options(osv_db=db))
    out["_seconds"] = time.perf_counter() - started
    return out


def test_vulnerable_apps_match_golden(results):
    golden = json.loads(GOLDEN.read_text())
    for name in ("vibe-shop-vulnerable", "py-saas-vulnerable"):
        assert summary(results[name]) == golden[name], name


def test_fixed_apps_are_clean(results):
    for name in ("vibe-shop-fixed", "py-saas-fixed"):
        assert summary(results[name]) == [], name


def test_vulnerable_apps_cover_the_mvp_rules(results):
    seen = {cf.rule.id for n in ("vibe-shop-vulnerable", "py-saas-vulnerable")
            for cf in results[n].findings}
    expected = {"PAY-001", "PAY-006", "PAY-007", "SEC-001", "SEC-002", "SEC-003", "SUPA-001",
                "SUPA-002", "SUPA-003", "AUTH-001", "AUTH-002", "AUTH-003", "AUTH-005",
                "AUTH-006", "XSS-001", "CORS-001", "DEP-001"}
    assert expected <= seen, expected - seen


def test_fixture_suite_is_fast(results):
    assert results["_seconds"] < 2.0


def test_scan_makes_no_network_calls(tmp_path, no_network):
    db = make_osv_db(tmp_path / "osv.db", FIXTURE_OSV)
    root = copy_fixture("vibe-shop-vulnerable", tmp_path)
    res = check(root, Options(osv_db=db))
    assert res.findings and not no_network


def regenerate(path: Path = GOLDEN) -> None:   # pragma: no cover - maintenance helper
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        base = Path(d)
        db = make_osv_db(base / "osv.db", FIXTURE_OSV)
        data = {n: summary(check(copy_fixture(n, base), Options(osv_db=db)))
                for n in ("vibe-shop-vulnerable", "py-saas-vulnerable")}
    path.write_text(json.dumps(data, indent=2) + "\n")


if __name__ == "__main__":   # pragma: no cover
    regenerate()

"""Version comparison and local `version: auto` detection (no network, fake app bundles)."""

from __future__ import annotations

import plistlib

import pytest

from vigil import versions
from vigil.versions import compare, detect


@pytest.mark.parametrize("a, b, want", [
    ("159.0.8154.112", "123.0.6312.122", 1),
    ("123.0.6312.121", "123.0.6312.122", -1),
    ("123.0.6312.122", "123.0.6312.122", 0),
    ("14.4", "14.4.0", 0),          # missing trailing parts count as 0
    ("14.4.1", "14.4", 1),
    ("14.10", "14.9", 1),           # numeric, not lexical
    ("2.0", "10.0", -1),
    ("v1.2.3", "1.2.3", 0),         # leading v ignored
    ("1.2-3", "1.2.3", 0),          # separators are equivalent
    ("1.2.3a", "1.2.3a", 0),        # identical non-numeric parts are fine
])
def test_compare(a, b, want):
    assert compare(a, b) == want


@pytest.mark.parametrize("a, b", [
    ("1.2rc1", "1.2.1"),            # non-numeric part that differs: cannot tell
    ("1.2.3a", "1.2.3b"),
    ("", "1.0"),
    ("*", "1.0"),
    ("1.0", "-"),
])
def test_compare_unsure_returns_none(a, b):
    assert compare(a, b) is None


def _fake_app(root, bundle, version):
    contents = root / bundle / "Contents"
    contents.mkdir(parents=True)
    with (contents / "Info.plist").open("wb") as fh:
        plistlib.dump({"CFBundleShortVersionString": version, "CFBundleName": bundle}, fh)


def test_detect_reads_info_plist(tmp_path):
    _fake_app(tmp_path, "Google Chrome.app", "159.0.8154.112")
    _fake_app(tmp_path, "Firefox.app", "146.0.1")
    dirs = (tmp_path,)
    assert detect("google", "chromium", system="Darwin", app_dirs=dirs) == "159.0.8154.112"
    assert detect("Google", "Chrome", system="Darwin", app_dirs=dirs) == "159.0.8154.112"
    assert detect("mozilla", "firefox", system="Darwin", app_dirs=dirs) == "146.0.1"


def test_detect_unknown_app_or_missing_bundle(tmp_path):
    dirs = (tmp_path,)
    assert detect("microsoft", "edge", system="Darwin", app_dirs=dirs) is None   # not installed
    assert detect("acme", "widget", system="Darwin", app_dirs=dirs) is None      # not in the table


def test_detect_tries_each_app_dir(tmp_path):
    first, second = tmp_path / "a", tmp_path / "b"
    first.mkdir()
    _fake_app(second, "Microsoft Edge.app", "143.0.3650.66")
    assert detect("microsoft", "edge", system="Darwin", app_dirs=(first, second)) == "143.0.3650.66"


def test_detect_broken_plist_is_unknown(tmp_path):
    contents = tmp_path / "Safari.app" / "Contents"
    contents.mkdir(parents=True)
    (contents / "Info.plist").write_bytes(b"not a plist")
    assert detect("apple", "safari", system="Darwin", app_dirs=(tmp_path,)) is None


def test_detect_macos_version():
    assert detect("apple", "macos", system="Darwin", mac_ver=lambda: ("26.2", ("", "", ""), "arm64")) == "26.2"
    assert detect("apple", "macos", system="Darwin", mac_ver=lambda: ("", ("", "", ""), "")) is None


def test_detect_other_platforms_return_none(tmp_path):
    _fake_app(tmp_path, "Google Chrome.app", "159.0.8154.112")
    for system in ("Linux", "Windows"):
        assert detect("google", "chromium", system=system, app_dirs=(tmp_path,)) is None


def test_mapping_table_is_small_and_explicit():
    # Detection must never turn into a disk scan: only listed bundles are read.
    assert len(versions.MAC_APPS) < 20

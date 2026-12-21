"""Which version of a declared product runs here, and how two versions compare.

Detection (`version: auto`) is best effort and strictly local: it reads the
Info.plist of a few well-known macOS apps and the macOS version itself. It
never scans the disk and never touches the network. Anything it cannot
resolve returns None, and the caller falls back to "version unknown".
"""

from __future__ import annotations

import platform
import plistlib
import re
from pathlib import Path

AUTO = "auto"

# (vendor, product) as declared, lowercased -> app bundle names to try, in order.
# Chromium has no standalone app on most machines; Chrome reports the same version.
MAC_APPS: dict[tuple[str, str], tuple[str, ...]] = {
    ("google", "chromium"): ("Google Chrome.app", "Chromium.app"),
    ("google", "chrome"): ("Google Chrome.app",),
    ("microsoft", "edge"): ("Microsoft Edge.app",),
    ("microsoft", "edge chromium"): ("Microsoft Edge.app",),
    ("brave", "brave"): ("Brave Browser.app",),
    ("brave", "brave browser"): ("Brave Browser.app",),
    ("mozilla", "firefox"): ("Firefox.app",),
    ("apple", "safari"): ("Safari.app",),
}
MAC_OS_PRODUCTS = {("apple", "macos"), ("apple", "mac os x"), ("apple", "mac_os_x")}

DEFAULT_APP_DIRS = (Path("/Applications"), Path.home() / "Applications")


def detect(vendor: str, product: str, *, system: str | None = None,
           app_dirs: tuple[Path, ...] | None = None, mac_ver=platform.mac_ver) -> str | None:
    """Installed version of vendor:product on this machine, or None if unknown."""
    key = (vendor.strip().lower(), product.strip().lower())
    if (system or platform.system()) != "Darwin":
        return None  # Linux/Windows: no reliable cheap source, so stay unknown.
    if key in MAC_OS_PRODUCTS:
        try:
            ver = mac_ver()[0]
        except Exception:
            return None
        return ver or None
    for bundle in MAC_APPS.get(key, ()):
        for root in app_dirs or DEFAULT_APP_DIRS:
            ver = _bundle_version(root / bundle / "Contents" / "Info.plist")
            if ver:
                return ver
    return None


def _bundle_version(plist: Path) -> str | None:
    try:
        with plist.open("rb") as fh:
            data = plistlib.load(fh)
    except (OSError, plistlib.InvalidFileException, ValueError):
        return None
    ver = data.get("CFBundleShortVersionString") if isinstance(data, dict) else None
    return (str(ver).strip() or None) if ver else None


# -- comparison ---------------------------------------------------------------

_SPLIT = re.compile(r"[.\-_+]")


def compare(a: str, b: str) -> int | None:
    """-1, 0 or 1 like cmp(a, b) for dotted versions; None when it cannot tell.

    Numeric parts compare as numbers and missing trailing parts count as 0
    ("14.4" == "14.4.0"). A non-numeric part that differs ("1.2rc1" vs "1.2.1")
    makes the answer None, so callers can treat the case as unsure and stay
    on the safe side.
    """
    pa, pb = _parts(a), _parts(b)
    if not pa or not pb:
        return None
    for i in range(max(len(pa), len(pb))):
        x = pa[i] if i < len(pa) else "0"
        y = pb[i] if i < len(pb) else "0"
        if x == y:
            continue
        if x.isdigit() and y.isdigit():
            return -1 if int(x) < int(y) else 1
        return None
    return 0


def _parts(v: str) -> list[str]:
    v = (v or "").strip().lower().lstrip("v")
    if not v or v in ("*", "-"):
        return []
    parts = [p for p in _SPLIT.split(v) if p != ""]
    # Drop trailing zero parts so "1.0" and "1" compare equal without padding tricks.
    while len(parts) > 1 and parts[-1].isdigit() and int(parts[-1]) == 0:
        parts.pop()
    return parts

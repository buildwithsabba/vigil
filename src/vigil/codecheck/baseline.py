"""Baseline: fingerprints of accepted findings, so only new ones fail CI or alert.

The file holds fingerprints only (no paths, no snippets), so it is safe to commit.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

DEFAULT = Path(".vigil") / "code-check-baseline.json"


def path_for(root: Path, explicit: str | None) -> Path:
    if explicit:
        p = Path(explicit)
        return p if p.is_absolute() else Path.cwd() / p
    return root / DEFAULT


def load(path: Path) -> set[str]:
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return set()
    fps = data.get("fingerprints", []) if isinstance(data, dict) else []
    return {str(x) for x in fps if isinstance(x, str)}


def write(path: Path, fingerprints: set[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = {"tool": "vigil code-check", "version": 1,
           "updated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "fingerprints": sorted(fingerprints)}
    path.write_text(json.dumps(doc, indent=2) + "\n")

"""`--new-since REF`: what this version adds compared with an earlier commit.

The earlier version is written to a temporary directory with its own index, reading the
repository's objects. Nothing in the repository changes, and none of its hooks run.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
from dataclasses import replace
from pathlib import Path

from .engine import Options, check


class BaseNotFound(RuntimeError):
    """The ref is not in this clone (or this is not a git repository)."""


def _git(cwd: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    r = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-C", str(cwd), *args],
                       capture_output=True, text=True, timeout=120, env=env)
    if r.returncode:
        raise BaseNotFound((r.stderr.strip().splitlines() or ["git failed"])[-1])
    return r.stdout.strip()


def fingerprints_at(root: Path, ref: str, opts: Options, asset: str) -> set[str]:
    """Fingerprints of the findings in `root` as it was at `ref`."""
    if not ref or ref.startswith("-"):
        raise BaseNotFound(f"not a git ref: {ref!r}")
    sha = _git(root, "rev-parse", "--verify", "--quiet", "--end-of-options", ref + "^{commit}")
    objects = _git(root, "rev-parse", "--path-format=absolute", "--git-path", "objects")
    prefix = _git(root, "rev-parse", "--show-prefix")
    with tempfile.TemporaryDirectory(prefix="vigil-base-") as tmp:
        base = Path(tmp).resolve()
        _git(base, "init", "--quiet", "--template=")
        (base / ".git" / "objects" / "info").mkdir(parents=True, exist_ok=True)
        (base / ".git" / "objects" / "info" / "alternates").write_text(objects + "\n")
        _git(base, "read-tree", sha)
        _git(base, "checkout-index", "--all", "--force")
        sub = base / prefix
        if not sub.is_dir():
            return set()              # the checked folder did not exist yet
        # Every confidence: a finding that was a weaker guess before is not new.
        res = check(sub, replace(opts, name=asset, staged=False, changed="",
                                 min_confidence="low"))
        return {cf.finding.fingerprint for cf in res.findings}

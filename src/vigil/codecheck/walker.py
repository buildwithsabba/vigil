"""Which files code-check reads.

Inside a git work tree: `git ls-files` (tracked) plus untracked files that are not
ignored, so a `.env` that git ignores is never read. Outside git: a plain walk.
Either way, dependency/build folders, minified bundles, binaries and files over
1 MB are skipped, and `.vigilignore` (gitignore-style globs) plus configured
excludes are honoured. Only local `git` subprocesses run; nothing touches the network.
"""

from __future__ import annotations

import fnmatch
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

MAX_BYTES = 1_000_000
MAX_LOCK_BYTES = 25_000_000      # lockfiles are big and still worth reading
SKIP_DIRS = {
    "node_modules", ".next", ".nuxt", ".svelte-kit", ".output", "dist", "build", "out",
    ".venv", "venv", "env", "vendor", "coverage", ".git", "__pycache__", ".turbo",
    ".vercel", ".netlify", ".cache", ".parcel-cache", "bower_components", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", ".tox", "site-packages", ".expo", "Pods",
}
BINARY_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff", ".avif", ".heic",
    ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war",
    ".mp3", ".mp4", ".mov", ".avi", ".webm", ".wav", ".ogg", ".flac", ".m4a",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".psd", ".ai", ".sketch", ".fig",
    ".so", ".dylib", ".dll", ".exe", ".bin", ".class", ".pyc", ".o", ".a", ".wasm",
    ".sqlite", ".db", ".lockb", ".xlsx", ".xls", ".docx", ".doc", ".pptx", ".key",
}


@dataclass
class SourceFile:
    rel: str                  # posix path relative to the root
    path: Path
    _text: str | None = field(default=None, repr=False)

    @property
    def text(self) -> str:
        if self._text is None:
            try:
                self._text = self.path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                self._text = ""
        return self._text


@dataclass
class FileSet:
    root: Path
    files: list[SourceFile]               # every readable text file (context)
    selected: set[str]                    # rel paths findings may be reported on
    tracked: set[str] = field(default_factory=set)   # git-tracked rel paths (empty outside git)
    in_git: bool = False
    skipped: list[str] = field(default_factory=list)  # "path (reason)"

    def by_rel(self) -> dict[str, SourceFile]:
        return {f.rel: f for f in self.files}


def _git(root: Path, *args: str) -> list[str] | None:
    try:
        out = subprocess.run(["git", "-C", str(root), *args], capture_output=True,
                             timeout=60, check=True)
    except (OSError, subprocess.SubprocessError):
        return None
    return [p for p in out.stdout.decode("utf-8", "replace").split("\0") if p]


def in_git_tree(root: Path) -> bool:
    try:
        out = subprocess.run(["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
                             capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return out.returncode == 0 and out.stdout.strip() == b"true"


def load_ignore(root: Path, extra: list[str] | None = None) -> list[str]:
    pats: list[str] = []
    p = root / ".vigilignore"
    if p.is_file():
        for line in p.read_text(errors="replace").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                pats.append(line)
    pats.extend(extra or [])
    return pats


def ignored(rel: str, patterns: list[str]) -> bool:
    """gitignore-flavoured matching: `dir/`, `**/x`, `*.ext`, anchored `/x`."""
    for raw in patterns:
        pat = raw.strip()
        if not pat:
            continue
        anchored = pat.startswith("/")
        pat = pat.lstrip("/")
        if pat.endswith("/"):
            pat = pat.rstrip("/") + "/**"
        candidates = [pat] if anchored or "/" in pat.rstrip("/*") else [pat, "**/" + pat]
        for c in candidates:
            if fnmatch.fnmatchcase(rel, c) or fnmatch.fnmatchcase(rel, c.rstrip("/*")):
                return True
            if c.endswith("/**") and (rel + "/").startswith(c[:-2]):
                return True
            if c.startswith("**/") and fnmatch.fnmatchcase(rel, c[3:]):
                return True
    return False


def _skip_reason(rel: str, path: Path) -> str | None:
    parts = rel.split("/")
    if any(p in SKIP_DIRS for p in parts[:-1]):
        return "dependency/build folder"
    name = parts[-1]
    suffix = Path(name).suffix.lower()
    if suffix in BINARY_EXT:
        return "binary"
    if name.endswith((".min.js", ".min.css", ".map", ".bundle.js", ".chunk.js")):
        return "minified/bundle"
    try:
        size = path.stat().st_size
    except OSError:
        return "unreadable"
    from .lockfiles import is_lockfile
    if size > (MAX_LOCK_BYTES if is_lockfile(rel) else MAX_BYTES):
        return "over 1 MB"
    if size == 0:
        return "empty"
    try:
        with path.open("rb") as fh:
            head = fh.read(8192)
    except OSError:
        return "unreadable"
    if b"\0" in head:
        return "binary"
    if suffix in (".js", ".mjs", ".cjs", ".css") and size > 20_000:
        # A long JS file with very long lines is a build artefact, not source.
        lines = head.count(b"\n") + 1
        if len(head) / lines > 500:
            return "minified/bundle"
    return None


def collect(root: str | Path, *, exclude: list[str] | None = None, staged: bool = False,
            changed: str | None = None) -> FileSet:
    """List the files to read. `staged` / `changed` restrict where findings are reported,
    not what is read for context (SQL migrations, imports, lockfiles)."""
    root = Path(root).resolve()
    patterns = load_ignore(root, exclude)
    git = in_git_tree(root)
    tracked: set[str] = set()
    if git:
        tracked_list = _git(root, "ls-files", "-z", "--cached") or []
        others = _git(root, "ls-files", "-z", "--others", "--exclude-standard") or []
        tracked = set(tracked_list)
        names = sorted(set(tracked_list) | set(others))   # relative to root (git -C)
    else:
        names = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fn in filenames:
                full = Path(dirpath) / fn
                names.append(full.relative_to(root).as_posix())
        names.sort()

    files: list[SourceFile] = []
    skipped: list[str] = []
    for rel in names:
        path = root / rel
        if not path.is_file() or path.is_symlink():
            continue
        if ignored(rel, patterns):
            continue
        reason = _skip_reason(rel, path)
        if reason:
            if reason == "over 1 MB":
                skipped.append(f"{rel} ({reason})")
            continue
        files.append(SourceFile(rel, path))

    all_rel = {f.rel for f in files}
    selected = set(all_rel)
    if staged and git:
        sel = _git(root, "diff", "--cached", "--name-only", "--relative", "--diff-filter=ACMR", "-z") or []
        selected = all_rel & set(sel)
    elif changed and git:
        sel = set(_git(root, "diff", "--name-only", "--relative", "--diff-filter=ACMR", "-z", changed) or [])
        sel |= set(_git(root, "ls-files", "-z", "--others", "--exclude-standard") or [])
        selected = all_rel & sel
    return FileSet(root=root, files=files, selected=selected, tracked=tracked, in_git=git,
                   skipped=skipped)

"""Read installed package versions from lockfiles (npm, pnpm, yarn, bun, pip, poetry, uv).

Pure parsing of local files. `bun.lockb` (binary) is not read; we say so.
"""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass

NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock",
             "bun.lock")
PY_LOCKS = ("poetry.lock", "uv.lock", "Pipfile.lock")
LOCK_NAMES = NPM_LOCKS + PY_LOCKS


def is_lockfile(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    return name in LOCK_NAMES or bool(re.fullmatch(r"requirements[\w.-]*\.txt", name))


@dataclass(frozen=True)
class Package:
    ecosystem: str       # "npm" or "PyPI"
    name: str
    version: str
    lockfile: str        # rel path
    offset: int          # where the entry is, for a line number


def pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _find(text: str, needle: str, start: int = 0) -> int:
    i = text.find(needle, start)
    return max(i, 0)


def parse_package_lock(rel: str, text: str) -> list[Package]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    out: list[Package] = []
    pkgs = data.get("packages")
    if isinstance(pkgs, dict):
        for key, meta in pkgs.items():
            if not key or not isinstance(meta, dict) or "node_modules/" not in key:
                continue
            if meta.get("link"):
                continue
            name = meta.get("name") or key.rsplit("node_modules/", 1)[-1]
            ver = meta.get("version")
            if ver:
                out.append(Package("npm", name, str(ver), rel, _find(text, f'"{key}"')))
        return out

    def walk(deps: dict, prefix: str):
        for name, meta in (deps or {}).items():
            if isinstance(meta, dict) and meta.get("version"):
                out.append(Package("npm", name, str(meta["version"]), rel,
                                   _find(text, f'"{name}"')))
                walk(meta.get("dependencies") or {}, prefix + name + "/")

    walk(data.get("dependencies") or {}, "")
    return out


_PNPM_KEY = re.compile(r"^  ['\"]?/?(?P<name>@?[^@\s'\"(]+)@(?P<ver>[0-9][^\s'\"():]*)", re.M)
_PNPM_V5 = re.compile(r"^  ['\"]?/(?P<name>@?[^\s'\"]+?)/(?P<ver>[0-9][^\s'\"_():]*)", re.M)


def parse_pnpm(rel: str, text: str) -> list[Package]:
    out, seen = [], set()
    start = text.find("\npackages:")
    if start < 0:
        return out
    end = text.find("\nsnapshots:", start)
    body_end = end if end > 0 else len(text)
    region = text[start:body_end]
    for rx in (_PNPM_KEY, _PNPM_V5):
        for m in rx.finditer(region):
            key = (m.group("name"), m.group("ver"))
            if key in seen:
                continue
            seen.add(key)
            out.append(Package("npm", key[0], key[1], rel, start + m.start()))
    return out


_YARN_HEAD = re.compile(r'^(?P<head>"?@?[^\s"#][^\n]*?):\s*$', re.M)
_YARN_VER = re.compile(r'^\s+version:?\s+"?(?P<ver>[^"\s]+)"?\s*$', re.M)


def parse_yarn(rel: str, text: str) -> list[Package]:
    out, seen = [], set()
    for m in _YARN_HEAD.finditer(text):
        head = m.group("head")
        if head.startswith("__metadata"):
            continue
        first = head.split(",")[0].strip().strip('"')
        if "@" not in first[1:]:
            continue
        name = first[: first.index("@", 1)] if first.startswith("@") else first.split("@")[0]
        nxt = text.find("\n\n", m.end())
        block = text[m.end(): nxt if nxt > 0 else len(text)]
        v = _YARN_VER.search(block)
        if not v:
            continue
        key = (name, v.group("ver"))
        if key in seen:
            continue
        seen.add(key)
        out.append(Package("npm", name, v.group("ver"), rel, m.start()))
    return out


_BUN_ENTRY = re.compile(r'^\s*"(?P<key>[^"]+)":\s*\[\s*"(?P<id>@?[^"@]+)@(?P<ver>[^"]+)"', re.M)


def parse_bun(rel: str, text: str) -> list[Package]:
    out, seen = [], set()
    start = text.find('"packages"')
    for m in _BUN_ENTRY.finditer(text, max(start, 0)):
        ver = m.group("ver")
        if ver.startswith(("workspace:", "link:", "file:", "github:", "git+")):
            continue
        key = (m.group("id"), ver)
        if key in seen:
            continue
        seen.add(key)
        out.append(Package("npm", key[0], ver, rel, m.start()))
    return out


_REQ = re.compile(r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*"
                  r"(?P<ver>[A-Za-z0-9.!+_-]+)", re.M)


def parse_requirements(rel: str, text: str) -> list[Package]:
    return [Package("PyPI", pep503(m.group("name")), m.group("ver"), rel, m.start())
            for m in _REQ.finditer(text)]


def parse_toml_lock(rel: str, text: str) -> list[Package]:
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError):
        return []
    out = []
    for p in data.get("package", []) or []:
        if isinstance(p, dict) and p.get("name") and p.get("version"):
            src = p.get("source") or {}
            if isinstance(src, dict) and (src.get("editable") or src.get("virtual")):
                continue
            out.append(Package("PyPI", pep503(p["name"]), str(p["version"]), rel,
                               _find(text, f'name = "{p["name"]}"')))
    return out


def parse_pipfile_lock(rel: str, text: str) -> list[Package]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    out = []
    for section in ("default", "develop"):
        for name, meta in (data.get(section) or {}).items():
            ver = (meta or {}).get("version", "") if isinstance(meta, dict) else ""
            if ver.startswith("=="):
                out.append(Package("PyPI", pep503(name), ver[2:], rel, _find(text, f'"{name}"')))
    return out


def parse(rel: str, text: str) -> list[Package]:
    name = rel.rsplit("/", 1)[-1]
    if name in ("package-lock.json", "npm-shrinkwrap.json"):
        return parse_package_lock(rel, text)
    if name == "pnpm-lock.yaml":
        return parse_pnpm(rel, text)
    if name == "yarn.lock":
        return parse_yarn(rel, text)
    if name == "bun.lock":
        return parse_bun(rel, text)
    if name in ("poetry.lock", "uv.lock"):
        return parse_toml_lock(rel, text)
    if name == "Pipfile.lock":
        return parse_pipfile_lock(rel, text)
    if name.startswith("requirements") and name.endswith(".txt"):
        return parse_requirements(rel, text)
    return []

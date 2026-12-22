"""Rule metadata and the YAML pattern language.

A rule file (`rules/*.yaml`) holds a list of rules. Each rule has metadata (id,
title, category, stacks, files, where, confidence, urgency, cwe, owasp, message,
fix, docs), embedded `examples: {bad: [...], good: [...]}` that the test suite runs,
and either `match:` / `variants:` (a pattern tree) or `engine: python` (a check in
`checks.py` for structured inputs such as SQL migrations and lockfiles).

Pattern nodes (a mapping with exactly one of these keys, unless noted):

    regex: <python regex>          positional: every match is a location
                                   (a named group `m`, or `m2` in another
                                   alternative, narrows the location)
    any: [nodes]                   true if one child is; locations = union
    all: [nodes]                   true if every child is; locations = the first
                                   positional child, filtered by near / not-near
    not: node                      condition
    inside-file: node              condition over the whole file
    not-inside-file: node          ... (both accept `follow-imports: true` next to
                                   the node keys: also look in imported files)
    near: {regex, lines}           keep locations with a match within N lines
    not-near: {regex, lines}       drop them
    path: <regex>                  condition on the file path
    in-client-file: true|false     condition from the stack detector
    in-server-file: true|false
    stack: <name>                  condition: the project uses this stack
    config-helper: auth_helpers|webhook_verifiers
                                   positional: calls to helpers named in vigil.yaml
"""

from __future__ import annotations

import fnmatch
import functools
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

import yaml

RULES_DIR = Path(__file__).parent / "rules"
CONFIDENCE = ("low", "medium", "high")
CONF_RANK = {c: i for i, c in enumerate(CONFIDENCE)}
CAP = {"low": 3, "medium": 4, "high": 5}
DOCS_BASE = "https://github.com/buildwithsabba/vigil/blob/main/docs/code-check/rules.md#"

_RULE_KEYS = {"id", "title", "category", "stacks", "files", "exclude", "where", "confidence",
              "urgency", "cwe", "owasp", "message", "fix", "docs", "match", "variants",
              "engine", "examples", "mvp"}
_VARIANT_KEYS = {"name", "title", "urgency", "confidence", "message", "match", "where", "files"}
_NODE_KEYS = {"regex", "any", "all", "not", "inside-file", "not-inside-file", "near",
              "not-near", "path", "in-client-file", "in-server-file", "stack", "config-helper"}
_FLAG_KEYS = {"follow-imports"}


class RuleError(ValueError):
    """A rule file is malformed."""


@dataclass
class Variant:
    name: str
    match: dict | None
    urgency: int
    confidence: str
    title: str = ""
    message: str = ""
    where: str = "any"
    files: list[str] = field(default_factory=list)


@dataclass
class Rule:
    id: str
    title: str
    category: str
    confidence: str
    urgency: int
    message: str
    fix: str
    docs: str
    stacks: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    where: str = "any"
    cwe: str = ""
    owasp: str = ""
    engine: str = "pattern"
    variants: list[Variant] = field(default_factory=list)
    examples: dict = field(default_factory=dict)
    mvp: bool = True

    @property
    def max_urgency(self) -> int:
        return max([self.urgency] + [v.urgency for v in self.variants])

    def confidences(self) -> set[str]:
        return {self.confidence} | {v.confidence for v in self.variants}


# --- globs --------------------------------------------------------------------
@functools.lru_cache(maxsize=512)
def glob_re(pattern: str) -> re.Pattern:
    """`**` crosses directories, `*` does not; `{a,b}` alternatives."""
    i, out = 0, ""
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**/", i):
            out += r"(?:.*/)?"
            i += 3
            continue
        if pattern.startswith("**", i):
            out += ".*"
            i += 2
            continue
        if c == "*":
            out += "[^/]*"
        elif c == "?":
            out += "[^/]"
        elif c == "{":
            j = pattern.index("}", i)
            out += "(?:" + "|".join(re.escape(x) for x in pattern[i + 1:j].split(",")) + ")"
            i = j + 1
            continue
        else:
            out += re.escape(c)
        i += 1
    return re.compile(out + r"\Z")


def glob_match(rel: str, patterns: list[str]) -> bool:
    return any(glob_re(p).match(rel) or (("/" not in p) and fnmatch.fnmatchcase(
        rel.rsplit("/", 1)[-1], p)) for p in patterns)


# --- loading and validation ----------------------------------------------------
def _check_node(node, where: str) -> None:
    if isinstance(node, list):
        for n in node:
            _check_node(n, where)
        return
    if not isinstance(node, dict):
        raise RuleError(f"{where}: pattern node must be a mapping, got {node!r}")
    keys = set(node) - _FLAG_KEYS
    unknown = keys - _NODE_KEYS
    if unknown:
        raise RuleError(f"{where}: unknown pattern key(s) {sorted(unknown)}")
    if len(keys) != 1:
        raise RuleError(f"{where}: a pattern node needs exactly one key, got {sorted(keys)}")
    (k,) = keys
    v = node[k]
    if k == "regex" or k == "path":
        try:
            re.compile(v)
        except re.error as exc:
            raise RuleError(f"{where}: bad regex {v!r}: {exc}") from None
    elif k in ("any", "all"):
        if not isinstance(v, list) or not v:
            raise RuleError(f"{where}: {k} needs a non-empty list")
        _check_node(v, where)
    elif k in ("not", "inside-file", "not-inside-file"):
        _check_node(v, where)
    elif k in ("near", "not-near"):
        if not isinstance(v, dict) or "regex" not in v:
            raise RuleError(f"{where}: {k} needs {{regex, lines}}")
        re.compile(v["regex"])
    elif k in ("in-client-file", "in-server-file"):
        if not isinstance(v, bool):
            raise RuleError(f"{where}: {k} must be true or false")
    elif k == "config-helper":
        if v not in ("auth_helpers", "webhook_verifiers"):
            raise RuleError(f"{where}: config-helper must be auth_helpers or webhook_verifiers")


def _variant(raw: dict, rule: dict, where: str) -> Variant:
    unknown = set(raw) - _VARIANT_KEYS
    if unknown:
        raise RuleError(f"{where}: unknown variant key(s) {sorted(unknown)}")
    if "match" not in raw:
        raise RuleError(f"{where}: variant needs a match")
    _check_node(raw["match"], where)
    conf = raw.get("confidence", rule["confidence"])
    if conf not in CONFIDENCE:
        raise RuleError(f"{where}: confidence must be one of {CONFIDENCE}")
    urg = int(raw.get("urgency", rule["urgency"]))
    if urg not in (2, 3, 4, 5):
        raise RuleError(f"{where}: urgency must be 2..5")
    return Variant(name=str(raw.get("name", "default")), match=raw["match"], urgency=urg,
                   confidence=conf, title=raw.get("title", ""), message=raw.get("message", ""),
                   where=raw.get("where", rule.get("where", "any")),
                   files=list(raw.get("files", []) or []))


def parse_rule(raw: dict, source: str = "<rule>") -> Rule:
    if not isinstance(raw, dict):
        raise RuleError(f"{source}: a rule must be a mapping")
    rid = raw.get("id", "?")
    where = f"{source}:{rid}"
    unknown = set(raw) - _RULE_KEYS
    if unknown:
        raise RuleError(f"{where}: unknown key(s) {sorted(unknown)}")
    for req in ("id", "title", "category", "confidence", "urgency", "message", "fix",
                "examples"):
        if req not in raw:
            raise RuleError(f"{where}: missing {req}")
    if not re.fullmatch(r"[A-Z]+-\d{3}", str(raw["id"])):
        raise RuleError(f"{where}: id must look like PAY-001")
    if raw["confidence"] not in CONFIDENCE:
        raise RuleError(f"{where}: confidence must be one of {CONFIDENCE}")
    if int(raw["urgency"]) not in (2, 3, 4, 5):
        raise RuleError(f"{where}: urgency must be 2..5")
    if raw.get("where", "any") not in ("any", "client", "server"):
        raise RuleError(f"{where}: where must be any, client or server")
    engine = raw.get("engine", "pattern")
    if engine not in ("pattern", "python"):
        raise RuleError(f"{where}: engine must be pattern or python")
    ex = raw["examples"]
    if not isinstance(ex, dict) or not ex.get("bad") or not ex.get("good"):
        raise RuleError(f"{where}: examples needs non-empty bad and good lists")
    variants: list[Variant] = []
    if engine == "pattern":
        if ("match" in raw) == ("variants" in raw):
            raise RuleError(f"{where}: give either match or variants")
        if "match" in raw:
            variants.append(_variant({"match": raw["match"]}, raw, where))
        else:
            for i, v in enumerate(raw["variants"]):
                variants.append(_variant(v, raw, f"{where}[{i}]"))
    else:
        for i, v in enumerate(raw.get("variants", []) or []):
            if "match" not in v:
                v = {**v, "match": {"regex": "(?!)"}}   # python variants: metadata only
            variants.append(_variant(v, raw, f"{where}[{i}]"))
    return Rule(
        id=raw["id"], title=raw["title"], category=raw["category"],
        confidence=raw["confidence"], urgency=int(raw["urgency"]),
        message=" ".join(str(raw["message"]).split()), fix=" ".join(str(raw["fix"]).split()),
        docs=raw.get("docs") or DOCS_BASE + raw["id"].lower(),
        stacks=list(raw.get("stacks", []) or []), files=list(raw.get("files", []) or []),
        exclude=list(raw.get("exclude", []) or []), where=raw.get("where", "any"),
        cwe=str(raw.get("cwe", "")), owasp=str(raw.get("owasp", "")), engine=engine,
        variants=variants, examples=ex, mvp=bool(raw.get("mvp", True)))


@functools.lru_cache(maxsize=4)
def _load_dir(path: str) -> tuple[Rule, ...]:
    rules: list[Rule] = []
    seen: set[str] = set()
    for f in sorted(Path(path).glob("*.yaml")):
        data = yaml.safe_load(f.read_text(encoding="utf-8")) or []
        if not isinstance(data, list):
            raise RuleError(f"{f.name}: expected a list of rules")
        for raw in data:
            r = parse_rule(raw, f.name)
            if r.id in seen:
                raise RuleError(f"{f.name}: duplicate rule id {r.id}")
            seen.add(r.id)
            rules.append(r)
    return tuple(rules)


def load_rules(path: Path | None = None) -> list[Rule]:
    return list(_load_dir(str(path or RULES_DIR)))


# --- evaluation ------------------------------------------------------------------
@dataclass
class Result:
    ok: bool
    spans: list[tuple[int, int]] | None = None   # None = a condition, no locations


class FileView:
    """What a pattern sees: one file, the project around it and the helper names."""

    def __init__(self, rel: str, text: str, project, helpers: dict[str, list[str]],
                 line_of: Callable[[int], int]):
        self.rel = rel
        self.text = text
        self.project = project
        self.helpers = helpers
        self.line_of = line_of

    def texts(self, follow: bool) -> list[str]:
        out = [self.text]
        if follow and self.project is not None:
            seen = {self.rel}
            frontier = [self.rel]
            for _ in range(2):          # two levels of imports
                nxt = []
                for rel in frontier:
                    for dep in self.project.imports_of(rel):
                        if dep not in seen:
                            seen.add(dep)
                            nxt.append(dep)
                            out.append(self.project.files[dep].text)
                frontier = nxt
        return out


@functools.lru_cache(maxsize=4096)
def _rx(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.M)


def _helper_rx(names: list[str]) -> re.Pattern | None:
    names = [n for n in names if n and re.fullmatch(r"[\w$.]+", n)]
    if not names:
        return None
    return re.compile(r"\b(?:" + "|".join(re.escape(n) for n in names) + r")\s*\(")


def evaluate(node: dict, fv: FileView, text: str | None = None) -> Result:
    text = fv.text if text is None else text
    keys = set(node) - _FLAG_KEYS
    (k,) = keys
    v = node[k]
    if k == "regex":
        rx = _rx(v)
        spans = []
        for m in rx.finditer(text):
            for g in ("m", "m2"):
                if g in rx.groupindex and m.group(g) is not None:
                    spans.append(m.span(g))
                    break
            else:
                spans.append(m.span())
        return Result(bool(spans), spans)
    if k == "config-helper":
        rx = _helper_rx(fv.helpers.get(v, []))
        if rx is None:
            return Result(False, [])
        spans = [m.span() for m in rx.finditer(text)]
        return Result(bool(spans), spans)
    if k == "any":
        ok, spans, positional = False, [], False
        for child in v:
            r = evaluate(child, fv, text)
            if r.ok:
                ok = True
                if r.spans is not None:
                    positional = True
                    spans.extend(r.spans)
        return Result(ok, sorted(set(spans)) if positional else None)
    if k == "all":
        spans: list[tuple[int, int]] | None = None
        for child in v:
            ck = (set(child) - _FLAG_KEYS).pop()
            if ck in ("near", "not-near"):
                if spans is None:
                    continue
                rx = _rx(child[ck]["regex"])
                n = int(child[ck].get("lines", 10))
                lines = [fv.line_of(m.start()) for m in rx.finditer(text)]
                keep = []
                for s in spans:
                    ln = fv.line_of(s[0])
                    hit = any(abs(ln - x) <= n for x in lines)
                    if hit == (ck == "near"):
                        keep.append(s)
                spans = keep
                if not spans:
                    return Result(False, [])
                continue
            r = evaluate(child, fv, text)
            if not r.ok:
                return Result(False, [])
            if r.spans is not None and spans is None:
                spans = list(r.spans)
        return Result(True if spans is None else bool(spans), spans)
    if k == "not":
        return Result(not evaluate(v, fv, text).ok, None)
    if k in ("inside-file", "not-inside-file"):
        follow = bool(v.get("follow-imports")) if isinstance(v, dict) else False
        found = any(evaluate(v, fv, t).ok for t in fv.texts(follow))
        return Result(found if k == "inside-file" else not found, None)
    if k == "path":
        return Result(bool(re.search(v, fv.rel)), None)
    if k == "in-client-file":
        return Result(fv.project.is_client(fv.rel) == v, None)
    if k == "in-server-file":
        return Result(fv.project.is_server(fv.rel) == v, None)
    if k == "stack":
        return Result(fv.project.has(v), None)
    if k in ("near", "not-near"):
        raise RuleError(f"{k} is only valid inside all")
    raise RuleError(f"unknown pattern key {k}")

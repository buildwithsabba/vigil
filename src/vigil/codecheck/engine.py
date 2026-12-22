"""Run the rules over a file set and turn matches into Vigil findings.

One finding per rule per file (with an occurrence count), keyed
`<RULE>:<relpath>:<anchor>` so it keeps its fingerprint when code moves.
"""

from __future__ import annotations

import re
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

from ..models import Finding, Severity
from . import anchors as anc
from .redact import scrub
from .rules import CAP, CONF_RANK, FileView, Rule, evaluate, glob_match, load_rules
from .lockfiles import is_lockfile
from .stack import CODE_EXT, Project, detect
from .walker import FileSet, collect

SOURCE = "code-check"
URGENCY_SEVERITY = {5: Severity.CRITICAL, 4: Severity.HIGH, 3: Severity.MEDIUM, 2: Severity.LOW}
DISCLAIMER = "code-check is a set of heuristics. No findings does not mean no vulnerabilities."
DEFAULT_FILES = [f"**/*{e}" for e in CODE_EXT]
_CHECKABLE = CODE_EXT + (".html", ".sql", ".json", ".toml", ".yml", ".yaml", ".pem", ".key",
                         ".rules")


def is_code(rel: str) -> bool:
    """Source, SQL, configuration, .env or a lockfile: something at least one rule can read."""
    name = rel.rsplit("/", 1)[-1]
    return name.endswith(_CHECKABLE) or name.startswith(".env") or is_lockfile(rel)

IGNORE_RE = re.compile(
    r"vigil-ignore\s+(?P<ids>[A-Z]+-\d{3}(?:\s*,\s*[A-Z]+-\d{3})*)"
    r"(?:\s*:\s*(?P<reason>[^\n]*?))?\s*(?:\*/|-->|\}\})?\s*$", re.M)


@dataclass
class Options:
    name: str = ""
    min_confidence: str = "medium"
    exclude: list[str] = field(default_factory=list)
    auth_helpers: list[str] = field(default_factory=list)
    webhook_verifiers: list[str] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)        # restrict to these ids
    staged: bool = False
    changed: str = ""
    osv_db: Path | None = None                            # local OSV index (update-db)
    gate_stacks: bool = True                              # False only for rule examples


@dataclass
class Match:
    rule_id: str
    path: str
    line: int
    anchor_text: str        # normalised, already redacted
    symbol: str = ""
    urgency: int = 3
    confidence: str = "medium"
    variant: str = ""
    title: str = ""
    note: str = ""          # extra, redacted detail (table name, provider, package)
    message: str = ""
    group: str = ""         # sub-group within a file (one finding per package for DEP-001)

    @property
    def effective(self) -> int:
        return min(self.urgency, CAP[self.confidence])


@dataclass
class CodeFinding:
    rule: Rule
    path: str
    matches: list[Match]
    finding: Finding

    @property
    def lead(self) -> Match:
        return _lead(self.matches)

    @property
    def urgency(self) -> int:
        return self.lead.effective

    @property
    def confidence(self) -> str:
        return self.lead.confidence

    @property
    def line(self) -> int:
        return self.matches[0].line

    @property
    def anchor(self) -> str:
        return self.finding.key.rsplit(":", 1)[-1]


@dataclass
class CheckResult:
    root: Path
    asset: str
    stacks: list[str]
    files_scanned: int
    files_selected: int
    rules_run: list[str]
    findings: list[CodeFinding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    ignored: int = 0
    seconds: float = 0.0
    full: bool = True              # False for --staged / --changed (no auto-resolve)
    osv_used: bool = False
    code_files: int = 0            # files the rules can say something about (not docs, images…)

    @property
    def nothing_checked(self) -> bool:
        """A full check that met no code: a wrong or unmounted folder, not a clean one."""
        return self.full and not self.code_files and not self.findings

    @property
    def counts(self) -> dict[int, int]:
        out = {5: 0, 4: 0, 3: 0, 2: 0}
        for f in self.findings:
            out[f.urgency] += 1
        return out


class CheckContext:
    """What a python check gets: the files, the project and the options."""

    def __init__(self, fs: FileSet, project: Project, opts: Options, rule: Rule,
                 notes: list[str]):
        self.fs = fs
        self.project = project
        self.opts = opts
        self.rule = rule
        self.notes = notes
        self._idx: dict[str, anc.LineIndex] = {}

    def index(self, rel: str) -> anc.LineIndex:
        if rel not in self._idx:
            self._idx[rel] = anc.LineIndex(self.project.files[rel].text)
        return self._idx[rel]

    def match(self, rel: str, offset: int, text: str, *, urgency: int | None = None,
              confidence: str | None = None, variant: str = "", title: str = "",
              note: str = "", message: str = "", symbol: str | None = None,
              group: str = "") -> Match:
        idx = self.index(rel) if rel in self.project.files else None
        line = idx.line(offset) if idx else 1
        sym = symbol if symbol is not None else (idx.enclosing(offset) if idx else "")
        return Match(self.rule.id, rel, line, anc.normalise(scrub(text)), sym,
                     urgency if urgency is not None else self.rule.urgency,
                     confidence or self.rule.confidence, variant, title, scrub(note), message,
                     group)


def _lead(matches: list[Match]) -> Match:
    return max(matches, key=lambda m: (m.effective, CONF_RANK[m.confidence], -m.line))


def asset_name(root: Path, name: str = "") -> str:
    if name:
        return name
    try:
        out = subprocess.run(["git", "-C", str(root), "config", "--get", "remote.origin.url"],
                             capture_output=True, timeout=30)
        url = out.stdout.decode().strip()
    except (OSError, subprocess.SubprocessError):
        url = ""
    if url:
        url = re.sub(r"^[a-z+]+://[^@/]*@", "", url)      # strip credentials
        url = re.sub(r"^[a-z+]+://", "", url)
        url = re.sub(r"^[^@/]+@", "", url)
        url = re.sub(r"\.git$", "", url).rstrip("/")
        parts = re.split(r"[/:]", url)
        if len(parts) >= 2:
            return f"{parts[-2]}/{parts[-1]}"
    return root.name


def _rule_runs(rule: Rule, project: Project, opts: Options) -> bool:
    if opts.rules and rule.id not in opts.rules:
        return False
    if not any(CONF_RANK[c] >= CONF_RANK[opts.min_confidence] for c in rule.confidences()):
        return False
    if opts.gate_stacks and rule.stacks and "any" not in rule.stacks:
        return project.has(*rule.stacks)
    return True


def _where_ok(where: str, rel: str, project: Project) -> bool:
    if where == "client":
        return project.is_client(rel)
    if where == "server":
        return project.is_server(rel)
    return True


def _pattern_matches(rule: Rule, fs: FileSet, project: Project, opts: Options,
                     indexes: dict[str, anc.LineIndex], refine=None) -> list[Match]:
    out: list[Match] = []
    helpers = {"auth_helpers": opts.auth_helpers, "webhook_verifiers": opts.webhook_verifiers}
    files = rule.files or DEFAULT_FILES
    for f in fs.files:
        rel = f.rel
        if rel not in fs.selected or not glob_match(rel, files):
            continue
        if rule.exclude and glob_match(rel, rule.exclude):
            continue
        for v in rule.variants:
            if CONF_RANK[v.confidence] < CONF_RANK[opts.min_confidence]:
                continue
            if v.files and not glob_match(rel, v.files):
                continue
            if not _where_ok(v.where, rel, project):
                continue
            idx = indexes.get(rel)
            if idx is None:
                idx = indexes[rel] = anc.LineIndex(f.text)
            fv = FileView(rel, f.text, project, helpers, idx.line)
            res = evaluate(v.match, fv)
            if not res.ok:
                continue
            spans = res.spans or [(0, 0)]
            for s, e in spans:
                matched = f.text[s:e] if e > s else idx.line_text(idx.line(s))
                urgency, confidence = v.urgency, v.confidence
                if refine is not None:
                    verdict = refine(project, rel, f.text, s, e)
                    if verdict is None:
                        continue
                    urgency = min(urgency, verdict[0])
                    confidence = min(confidence, verdict[1], key=CONF_RANK.__getitem__)
                    if CONF_RANK[confidence] < CONF_RANK[opts.min_confidence]:
                        continue
                out.append(Match(rule.id, rel, idx.line(s), anc.normalise(scrub(matched)),
                                 idx.enclosing(s), urgency, confidence, v.name,
                                 v.title, "", v.message))
    return out


def _apply_ignores(matches: list[Match], project: Project) -> tuple[list[Match], int, list[Match]]:
    """Honour `vigil-ignore RULE: reason` on the line or the line above.

    An ignore without a reason is not honoured; it becomes a VIG-001 match.
    """
    kept, bad, n_ignored = [], [], 0
    seen_bad: set[tuple[str, int]] = set()
    for m in matches:
        f = project.files.get(m.path)
        if f is None:
            kept.append(m)
            continue
        idx = anc.LineIndex(f.text)
        honoured = False
        for ln in (m.line, m.line - 1):
            line = idx.line_text(ln)
            if "vigil-ignore" not in line:
                continue
            ig = IGNORE_RE.search(line)
            if not ig:
                continue
            ids = {x.strip() for x in ig.group("ids").split(",")}
            if m.rule_id not in ids:
                continue
            reason = (ig.group("reason") or "").strip()
            if reason:
                honoured = True
            elif (m.path, ln) not in seen_bad:
                seen_bad.add((m.path, ln))
                bad.append(Match("VIG-001", m.path, ln, anc.normalise(line), m.symbol, 2,
                                 "high", note=f"ignores {m.rule_id} without a reason"))
            break
        if honoured:
            n_ignored += 1
        else:
            kept.append(m)
    return kept, n_ignored, bad


def _drop_superseded_sql(matches: list[Match], fs: FileSet) -> list[Match]:
    """Drop SQL matches inside a function that a later migration replaces or drops."""
    if not any(m.path.endswith(".sql") for m in matches):
        return matches
    from .sql_migrations import superseded

    spans = superseded({f.rel: f.text for f in fs.files if f.rel.endswith(".sql")})
    if not spans:
        return matches
    out = []
    for m in matches:
        if m.path in spans:
            idx = anc.LineIndex(fs.by_rel()[m.path].text)
            if any(idx.line(s) <= m.line <= idx.line(e) for s, e in spans[m.path]):
                continue
        out.append(m)
    return out


def _detail(rule: Rule, lead: Match, matches: list[Match]) -> str:
    lines = sorted({m.line for m in matches})
    shown = ", ".join(str(x) for x in lines[:12]) + (", …" if len(lines) > 12 else "")
    where = f"Where: {lead.path} line{'s' if len(lines) > 1 else ''} {shown}"
    if len(matches) > 1:
        where += f" ({len(matches)} occurrences)"
    notes = []
    for m in sorted(matches, key=lambda m: m.line):
        if m.note and m.note not in notes:
            notes.append(m.note)
    note = (" Details: " + "; ".join(notes[:8]) + ("; …" if len(notes) > 8 else "") + ".") \
        if notes else ""
    message = lead.message or rule.message
    return scrub(f"{message} {where}.{note} Fix: {rule.fix} "
                 f"Confidence: {lead.confidence}. Rule urgency: {lead.urgency}.")


def to_findings(rules: dict[str, Rule], matches: list[Match], asset: str) -> list[CodeFinding]:
    groups: dict[tuple[str, str, str], list[Match]] = {}
    for m in matches:
        groups.setdefault((m.rule_id, m.path, m.group), []).append(m)
    out: list[CodeFinding] = []
    for (rid, path, _), ms in groups.items():
        rule = rules[rid]
        # De-duplicate identical locations reported by several variants: keep the strongest.
        best: dict[tuple[int, str], Match] = {}
        for m in ms:
            k = (m.line, m.anchor_text)
            if k not in best or (m.effective, CONF_RANK[m.confidence]) > \
                    (best[k].effective, CONF_RANK[best[k].confidence]):
                best[k] = m
        ms = sorted(best.values(), key=lambda m: (m.line, m.anchor_text))
        lead = _lead(ms)
        first = ms[0]
        anchor = anc.anchor(first.anchor_text, first.symbol)
        title = lead.title or rule.title
        f = Finding(source=SOURCE, key=f"{rid}:{path}:{anchor}",
                    severity=URGENCY_SEVERITY[lead.effective],
                    title=scrub(f"{rid} {title} · {path}:{lead.line}"), asset=asset,
                    detail=_detail(rule, lead, ms), url=rule.docs)
        out.append(CodeFinding(rule, path, ms, f))
    out.sort(key=lambda c: (-c.urgency, -CONF_RANK[c.confidence], c.rule.id, c.path))
    return out


def check(root: str | Path, opts: Options | None = None,
          rules: list[Rule] | None = None) -> CheckResult:
    """Run code-check on a local directory. Reads files; never writes, never fetches."""
    from . import checks  # noqa: F401  (registers the python checks)
    from .checks import PYTHON_CHECKS, REFINERS

    t0 = time.monotonic()
    opts = opts or Options()
    root = Path(root).resolve()
    fs = collect(root, exclude=opts.exclude, staged=opts.staged, changed=opts.changed or None)
    project = detect(fs)
    all_rules = rules if rules is not None else load_rules()
    by_id = {r.id: r for r in all_rules}
    run_rules = [r for r in all_rules if _rule_runs(r, project, opts)]
    notes: list[str] = []
    matches: list[Match] = []
    indexes: dict[str, anc.LineIndex] = {}
    for r in run_rules:
        if r.engine == "python":
            fn = PYTHON_CHECKS.get(r.id)
            if fn is None:
                continue
            ctx = CheckContext(fs, project, opts, r, notes)
            ms = [m for m in fn(ctx) if m.path in fs.selected or m.path not in fs.by_rel()]
            ms = [m for m in ms if CONF_RANK[m.confidence] >= CONF_RANK[opts.min_confidence]]
            matches.extend(ms)
        else:
            matches.extend(_pattern_matches(r, fs, project, opts, indexes,
                                            REFINERS.get(r.id)))
    matches = _drop_superseded_sql(matches, fs)
    matches, n_ignored, bad_ignores = _apply_ignores(matches, project)
    if "VIG-001" in by_id and (not opts.rules or "VIG-001" in opts.rules):
        matches.extend(bad_ignores)
    asset = asset_name(root, opts.name)
    findings = to_findings(by_id, matches, asset)
    res = CheckResult(root=root, asset=asset, stacks=sorted(project.stacks),
                      files_scanned=len(fs.files), files_selected=len(fs.selected),
                      rules_run=[r.id for r in run_rules], findings=findings, notes=notes,
                      skipped=fs.skipped, ignored=n_ignored,
                      full=not (opts.staged or opts.changed),
                      osv_used=any(n.startswith("OSV") for n in notes),
                      code_files=sum(1 for f in fs.files if is_code(f.rel)))
    if not fs.in_git:
        res.notes.append("Not a git work tree: SEC-003 (tracked .env files) could not be checked.")
    res.seconds = time.monotonic() - t0
    return res

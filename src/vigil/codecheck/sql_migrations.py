"""A small reader for Supabase/Postgres SQL: tables, RLS switches and policies.

Not a full SQL parser. It strips comments (keeping offsets), then finds the
statements that matter for RLS with targeted regexes, in migration order:
`supabase/migrations/*.sql` sorted by name first, then every other `.sql` file by
path. What the repo says is what we see: changes made in the dashboard are invisible.
"""

from __future__ import annotations

import functools
import re
from dataclasses import dataclass, field

_NAME = r'(?:"[^"]+"|[A-Za-z_][\w$]*)(?:\s*\.\s*(?:"[^"]+"|[A-Za-z_][\w$]*))?'
CREATE_TABLE = re.compile(
    r"\bcreate\s+(?:(?:global|local)\s+)?(?P<temp>temp(?:orary)?\s+|unlogged\s+)?table\s+"
    r"(?:if\s+not\s+exists\s+)?(?P<name>" + _NAME + r")\s*(?P<after>\(|as\b|partition\s+of\b|of\b)?",
    re.I)
RLS = re.compile(
    r"\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?P<name>" + _NAME + r")\s+"
    r"(?:[^;]*?\s)?(?P<mode>enable|disable)\s+row\s+level\s+security", re.I)
DROP_TABLE = re.compile(r"\bdrop\s+table\s+(?:if\s+exists\s+)?(?P<names>[^;]+)", re.I)
RENAME = re.compile(
    r"\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?P<name>" + _NAME + r")\s+rename\s+to\s+"
    r"(?P<new>" + _NAME + r")", re.I)
DYNAMIC_RLS = re.compile(
    r"(?:format\s*\(\s*|execute\s+)'[^']*alter\s+table\s+[^']*enable\s+row\s+level\s+security",
    re.I)
CREATE_POLICY = re.compile(
    r"\bcreate\s+policy\s+(?P<pname>\"[^\"]+\"|[\w$]+)\s+on\s+(?P<table>" + _NAME + r")"
    r"(?P<rest>[^;]*)", re.I)
DROP_POLICY = re.compile(
    r"\bdrop\s+policy\s+(?:if\s+exists\s+)?(?P<pname>\"[^\"]+\"|[\w$]+)\s+on\s+(?P<table>"
    + _NAME + r")", re.I)
SCHEMAS = re.compile(r"(?ms)^\s*\[api\].*?^\s*schemas\s*=\s*\[(?P<list>[^\]]*)\]")

PUBLIC_CONTENT = re.compile(
    r"(^|_)(posts?|articles?|blog\w*|courses?|categor(y|ies)|tags?|products?|plans?|prices?|"
    r"pricing|faqs?|testimonials?|badges?|countries|currencies|languages|locales|timezones|"
    r"settings_public|public_\w+|announcements?|events?|pages?|modules?|chapters?|reviews?|"
    r"authors?|instructors?|teachers?|partners?|cohorts?|levels?|skills?|achievements?)$")
SENSITIVE = re.compile(
    r"(profile|user|account|customer|member|student|client|order|payment|invoice|purchase|"
    r"subscription|billing|transaction|enrol|message|chat|conversation|note|document|file|"
    r"upload|credential|secret|token|key|session|email|lead|contact|application|booking|"
    r"address|phone|log|audit|private|personal|health|salary|wallet|credit|ticket)", re.I)
# Tables that are rarely meant to be world-readable, whatever the policy is called.
PRIVATE = re.compile(
    r"(admin|order|payment|invoice|purchase|billing|transaction|message|chat|conversation|"
    r"credential|secret|token|api_?key|session|lead|contact|booking|address|phone|"
    r"invite|_codes?$|deletion|health|salary|wallet|payout|withdraw|email)", re.I)
# Social and engagement data that apps show to everyone.
SOCIAL = re.compile(r"(^|_)(likes?|follow\w*|votes?|reactions?|leaderboards?|comments?|members?)$",
                    re.I)
# Tables that visitors are normally expected to write to.
OPEN_INBOX = re.compile(
    r"(contact|waitlist|wait_list|newsletter|subscriber|feedback|survey|response|lead|"
    r"analytics|event|telemetry|instrumentation|_logs?$|page_?view|abandoned)", re.I)
STATED_PUBLIC = re.compile(r"\b(public|anyone|everyone|everybody|all users|viewable)\b", re.I)
LOOKUP_TABLES = re.compile(
    r"^(countries|currencies|languages|locales|timezones|country_codes|units|"
    r"categories|tags|badges|achievements|levels)$")
SYSTEM_ROLES = {"service_role", "supabase_admin", "postgres", "supabase_auth_admin",
                "supabase_storage_admin", "dashboard_user"}


_TOKENS = re.compile(r"'(?:[^']|'')*'|--[^\n]*|/\*.*?(?:\*/|\Z)", re.S)


@functools.lru_cache(maxsize=2048)
def strip_comments(sql: str) -> str:
    """Blank out `--` and `/* */` comments, keeping every offset (and newlines)."""
    def blank(m: re.Match) -> str:
        t = m.group(0)
        if t.startswith("'"):
            return t
        return re.sub(r"[^\n]", " ", t)
    return _TOKENS.sub(blank, sql)


def norm_name(raw: str) -> tuple[str, str]:
    """(schema, table), schema defaulting to public; unquoted names are lowercased."""
    parts = re.split(r"\s*\.\s*", raw.strip())
    clean = [p[1:-1] if p.startswith('"') else p.lower() for p in parts]
    if len(clean) == 1:
        return "public", clean[0]
    return clean[0], clean[1]


def _paren(text: str, start: int) -> str | None:
    """The balanced (...) group starting at text[start] == '('."""
    if start >= len(text) or text[start] != "(":
        return None
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return text[start + 1:i]
    return None


@dataclass
class Table:
    schema: str
    name: str
    path: str
    offset: int
    rls: bool = False
    dropped: bool = False


@dataclass
class Policy:
    name: str
    schema: str
    table: str
    path: str
    offset: int
    command: str = "all"
    roles: list[str] = field(default_factory=lambda: ["public"])
    using: str | None = None
    check: str | None = None
    restrictive: bool = False
    dropped: bool = False


@dataclass
class SqlModel:
    tables: dict[tuple[str, str], Table] = field(default_factory=dict)
    policies: list[Policy] = field(default_factory=list)
    dynamic_rls: list[str] = field(default_factory=list)   # files enabling RLS in a loop
    exposed: set[str] = field(default_factory=lambda: {"public", "graphql_public"})


def order(paths: list[str]) -> list[str]:
    """Loose .sql files first (setup scripts, often older or copies), then the migrations,
    which are the deploy history and win: a migration can drop a loose file's policy."""
    mig = sorted(p for p in paths if re.search(r"(^|/)(supabase/)?migrations/[^/]+\.sql$", p))
    rest = sorted(p for p in paths if p not in mig)
    return rest + mig


FUNC_DEF = re.compile(
    r"\bcreate\s+(?:or\s+replace\s+)?function\s+(?P<name>" + _NAME + r")\s*\((?P<args>[^)]*)\)",
    re.I)
DROP_FUNC = re.compile(r"\bdrop\s+function\s+(?:if\s+exists\s+)?(?P<name>" + _NAME + r")", re.I)


def _func_key(name: str, args: str) -> tuple[str, str, int]:
    sch, fn = norm_name(name)
    n = len([a for a in args.split(",") if a.strip()])
    return sch, fn, n


def _body_end(text: str, start: int) -> int:
    """End of a function definition: its $tag$ body if one opens before the first `;`."""
    m = re.compile(r"\$(\w*)\$").search(text, start)
    semi = text.find(";", start)
    if m and (semi < 0 or m.start() < semi):
        close = text.find(m.group(0), m.end())
        if close > 0:
            return close + len(m.group(0))
    return semi if semi > 0 else len(text)


def superseded(files: dict[str, str]) -> dict[str, list[tuple[int, int]]]:
    """Spans of function definitions that a later file (in migration order) replaces or
    drops. Findings inside them describe code that is no longer live."""
    defs: list[tuple[tuple[str, str, int], str, int, int]] = []
    drops: list[tuple[tuple[str, str], str, int]] = []
    seq = order(list(files))
    rank = {p: i for i, p in enumerate(seq)}
    for path in seq:
        text = strip_comments(files[path])
        for m in FUNC_DEF.finditer(text):
            defs.append((_func_key(m.group("name"), m.group("args")), path, m.start(),
                         _body_end(text, m.end())))
        for m in DROP_FUNC.finditer(text):
            drops.append((norm_name(m.group("name")), path, m.start()))
    out: dict[str, list[tuple[int, int]]] = {}
    for i, (key, path, s, e) in enumerate(defs):
        later = any(k == key and (rank[p], s2) > (rank[path], s) for k, p, s2, _ in defs[i + 1:])
        dropped = any(k == key[:2] and (rank[p], s2) > (rank[path], s) for k, p, s2 in drops)
        if later or dropped:
            out.setdefault(path, []).append((s, e))
    return out


def parse_policy_rest(rest: str) -> dict:
    out: dict = {"command": "all", "roles": ["public"], "using": None, "check": None,
                 "restrictive": False}
    m = re.search(r"\bas\s+(permissive|restrictive)\b", rest, re.I)
    if m:
        out["restrictive"] = m.group(1).lower() == "restrictive"
    m = re.search(r"\bfor\s+(all|select|insert|update|delete)\b", rest, re.I)
    if m:
        out["command"] = m.group(1).lower()
    m = re.search(r"\bto\s+(.+?)(?=\busing\b|\bwith\s+check\b|$)", rest, re.I | re.S)
    if m:
        out["roles"] = [r.strip().strip('"').lower() for r in m.group(1).split(",")
                        if r.strip()]
    m = re.search(r"\busing\s*\(", rest, re.I)
    if m:
        out["using"] = _paren(rest, m.end() - 1)
    m = re.search(r"\bwith\s+check\s*\(", rest, re.I)
    if m:
        out["check"] = _paren(rest, m.end() - 1)
    return out


def build(files: dict[str, str], config_toml: str = "") -> SqlModel:
    """Model the final RLS state from SQL files ({rel path: text})."""
    model = SqlModel()
    if config_toml:
        m = SCHEMAS.search(config_toml)
        if m:
            model.exposed = {s.strip().strip("'\"") for s in m.group("list").split(",")
                             if s.strip()}
    pending: dict[tuple[str, str], bool] = {}
    enabled_somewhere: set[tuple[str, str]] = set()
    files = {p: t for p, t in files.items() if not _not_a_schema(p, t)}
    for path in order(list(files)):
        text = strip_comments(files[path])
        events: list[tuple[int, str, re.Match]] = []
        for rx, kind in ((CREATE_TABLE, "create"), (RLS, "rls"), (DROP_TABLE, "drop"),
                         (RENAME, "rename"), (CREATE_POLICY, "policy"),
                         (DROP_POLICY, "droppolicy")):
            for m in rx.finditer(text):
                events.append((m.start(), kind, m))
        if DYNAMIC_RLS.search(text):
            model.dynamic_rls.append(path)
        for off, kind, m in sorted(events, key=lambda e: e[0]):
            if kind == "create":
                if m.group("temp") or (m.group("after") or "").lower().startswith(("partition", "of")):
                    continue
                key = norm_name(m.group("name"))
                prev = model.tables.get(key)
                if prev and not prev.dropped:
                    continue          # `create table if not exists` again: keep the first
                model.tables[key] = Table(key[0], key[1], path, off,
                                          rls=pending.pop(key, False))
            elif kind == "rls":
                key = norm_name(m.group("name"))
                t = model.tables.get(key)
                on = m.group("mode").lower() == "enable"
                if on:
                    enabled_somewhere.add(key)
                if t and not t.dropped:
                    t.rls = on
                else:
                    pending[key] = on     # table not created (yet) in these files
            elif kind == "drop":
                for raw in m.group("names").split(","):
                    raw = re.sub(r"\s+(cascade|restrict)\s*$", "", raw.strip(), flags=re.I)
                    if not raw:
                        continue
                    t = model.tables.get(norm_name(raw))
                    if t:
                        t.dropped = True
            elif kind == "rename":
                old, new = norm_name(m.group("name")), norm_name(m.group("new"))
                t = model.tables.pop(old, None)
                if t:
                    t.name = new[1]
                    model.tables[(old[0], new[1])] = t
            elif kind == "policy":
                sch, tab = norm_name(m.group("table"))
                rest = parse_policy_rest(m.group("rest"))
                for p in model.policies:    # the same policy written again: the last one counts
                    if (p.name, p.table, p.schema) == (m.group("pname").strip('"'), tab, sch):
                        p.dropped = True
                model.policies.append(Policy(
                    name=m.group("pname").strip('"'), schema=sch, table=tab, path=path,
                    offset=off, command=rest["command"], roles=rest["roles"],
                    using=rest["using"], check=rest["check"], restrictive=rest["restrictive"]))
            elif kind == "droppolicy":
                name = m.group("pname").strip('"')
                sch, tab = norm_name(m.group("table"))
                for p in model.policies:
                    if p.name == name and p.table == tab and p.schema == sch:
                        p.dropped = True
    # Loose .sql files (no migrations directory) have no known run order, so RLS enabled in any
    # of them counts for a table created in another.
    for key, t in model.tables.items():
        if not t.rls and key in enabled_somewhere and "migrations/" not in t.path:
            t.rls = True
    return model


_NOT_SCHEMA_PATH = re.compile(r"(^|/)(tests?|__tests__|e2e|docs?|examples?)/", re.I)
_OTHER_DIALECT = re.compile(r"\bauto_increment\b|\bengine\s*=\s*innodb\b", re.I)


def _not_a_schema(path: str, text: str) -> bool:
    """Test and documentation SQL, or SQL for another database: never the live schema."""
    return bool(_NOT_SCHEMA_PATH.search(path) or _OTHER_DIALECT.search(text))


_TRUE = re.compile(r"^\(*\s*true\s*\)*$", re.I)
_AUTHENTICATED_ANY = re.compile(
    r"^\(*\s*(?:\(?\s*(?:auth\.role\(\)|\(\s*select\s+auth\.role\(\)\s*\))\s*\)?\s*=\s*"
    r"'authenticated'(?:::text)?|\(?\s*(?:auth\.uid\(\)|\(\s*select\s+auth\.uid\(\)\s*\))\s*\)?"
    r"\s+is\s+not\s+null)\s*\)*$", re.I)


def classify_expr(expr: str | None) -> str | None:
    """'true' for an always-true condition, 'authenticated' for any-logged-in-user."""
    if expr is None:
        return None
    e = " ".join(expr.split())
    if _TRUE.match(e) or e in ("1=1", "1 = 1"):
        return "true"
    if _AUTHENTICATED_ANY.match(e):
        return "authenticated"
    return None


def only_system_roles(roles: list[str]) -> bool:
    return bool(roles) and all(r in SYSTEM_ROLES for r in roles)

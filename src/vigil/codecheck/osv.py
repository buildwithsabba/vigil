"""A local, offline index of the public OSV vulnerability database.

`vigil code-check update-db` is the only command that downloads anything: the
public OSV exports per ecosystem (https://osv.dev, data mostly CC-BY-4.0) and,
optionally, CISA's KEV list for enrichment. It builds a compact SQLite index in
the state dir. Scans only read that file, so package names never leave the machine.
"""

from __future__ import annotations

import io
import json
import re
import sqlite3
import tempfile
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
ATTRIBUTION = ("Vulnerability data: OSV (https://osv.dev), mostly CC-BY-4.0; "
               "per-source licences apply.")
ECOSYSTEMS = ("npm", "PyPI")
STALE_DAYS = 7

SCHEMA = """
CREATE TABLE IF NOT EXISTS vulns (id TEXT PRIMARY KEY, summary TEXT, severity TEXT,
                                  aliases TEXT, modified TEXT);
CREATE TABLE IF NOT EXISTS affected (ecosystem TEXT, name TEXT, vuln_id TEXT, ranges TEXT,
                                     versions TEXT);
CREATE INDEX IF NOT EXISTS affected_pkg ON affected(ecosystem, name);
CREATE TABLE IF NOT EXISTS kev (cve TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""


# --- versions -----------------------------------------------------------------------
def semver_key(v: str):
    v = v.strip().lstrip("v=").split("+", 1)[0]
    main, _, pre = v.partition("-")
    nums = []
    for part in main.split("."):
        m = re.match(r"\d+", part)
        nums.append(int(m.group(0)) if m else 0)
    while len(nums) < 3:
        nums.append(0)
    if not pre:
        pre_key = (1,)
    else:
        pre_key = (0,) + tuple((0, int(x), "") if x.isdigit() else (1, 0, x)
                               for x in pre.split("."))
    return (tuple(nums), pre_key)


_PEP440 = re.compile(
    r"^\s*v?(?:(?P<epoch>\d+)!)?(?P<release>\d+(?:\.\d+)*)"
    r"(?:[-_.]?(?P<pre_l>a|b|c|rc|alpha|beta|pre|preview)[-_.]?(?P<pre_n>\d+)?)?"
    r"(?:-(?P<post_n1>\d+)|[-_.]?(?:post|rev|r)[-_.]?(?P<post_n2>\d+)?)?"
    r"(?:[-_.]?dev[-_.]?(?P<dev_n>\d+)?)?(?:\+.*)?\s*$", re.I)


def pep440_key(v: str):
    m = _PEP440.match(v)
    if not m:
        return (0, (0,), (2,), (0,), (1,))
    rel = [int(x) for x in m.group("release").split(".")]
    while len(rel) > 1 and rel[-1] == 0:
        rel.pop()
    pre_l = (m.group("pre_l") or "").lower()
    pre_l = {"alpha": "a", "beta": "b", "c": "rc", "pre": "rc", "preview": "rc"}.get(pre_l, pre_l)
    dev = m.group("dev_n")
    post = m.group("post_n1") or m.group("post_n2")
    if pre_l:
        pre = (1, {"a": 0, "b": 1, "rc": 2}[pre_l], int(m.group("pre_n") or 0))
    elif dev is not None and post is None:
        pre = (0,)               # 1.0.dev1 sorts before 1.0a1
    else:
        pre = (2,)
    post_k = (1, int(post)) if post is not None else (0,)
    dev_k = (0, int(dev)) if dev is not None else (1,)
    return (int(m.group("epoch") or 0), tuple(rel), pre, post_k, dev_k)


def vkey(ecosystem: str, v: str):
    return pep440_key(v) if ecosystem == "PyPI" else semver_key(v)


def affected(ecosystem: str, version: str, ranges: list, versions: list) -> bool:
    if version in (versions or []):
        return True
    v = vkey(ecosystem, version)
    for r in ranges or []:
        if r.get("type") not in ("SEMVER", "ECOSYSTEM"):
            continue
        events = r.get("events") or []

        def sort_key(e):
            val = next(iter(e.values()))
            return (0,) if val == "0" else (1, vkey(ecosystem, val))

        status = False
        for e in sorted(events, key=sort_key):
            if "introduced" in e:
                if e["introduced"] == "0" or v >= vkey(ecosystem, e["introduced"]):
                    status = True
            elif "fixed" in e:
                if v >= vkey(ecosystem, e["fixed"]):
                    status = False
            elif "last_affected" in e:
                if v > vkey(ecosystem, e["last_affected"]):
                    status = False
            elif "limit" in e:
                if v >= vkey(ecosystem, e["limit"]):
                    status = False
        if status:
            return True
    return False


def fixed_versions(ecosystem: str, version: str, ranges: list) -> list[str]:
    v = vkey(ecosystem, version)
    out = set()
    for r in ranges or []:
        for e in r.get("events") or []:
            f = e.get("fixed")
            if f and vkey(ecosystem, f) > v:
                out.add(f)
    return sorted(out, key=lambda x: vkey(ecosystem, x))


# --- index ------------------------------------------------------------------------
def _severity(rec: dict) -> str:
    ds = rec.get("database_specific") or {}
    sev = str(ds.get("severity") or "").upper()
    if sev == "MODERATE":
        sev = "MEDIUM"
    if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        return sev
    if str(rec.get("id", "")).startswith("MAL-"):
        return "CRITICAL"
    return "UNKNOWN"


def _norm(ecosystem: str, name: str) -> str:
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name


def build_index(db_path: Path, zips: dict[str, bytes | Path], kev: set[str] | None = None) -> dict:
    """Build (replace) the SQLite index from OSV export zips. Returns counts."""
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = db_path.with_suffix(".tmp")
    if tmp.exists():
        tmp.unlink()
    con = sqlite3.connect(tmp)
    con.executescript(SCHEMA)
    counts: dict[str, int] = {}
    for eco, src in zips.items():
        zf = zipfile.ZipFile(io.BytesIO(src) if isinstance(src, bytes) else src)
        n = 0
        for info in zf.infolist():
            if not info.filename.endswith(".json"):
                continue
            try:
                rec = json.loads(zf.read(info))
            except ValueError:
                continue
            if rec.get("withdrawn"):
                continue
            vid = rec.get("id")
            if not vid:
                continue
            con.execute("INSERT OR REPLACE INTO vulns VALUES (?,?,?,?,?)",
                        (vid, (rec.get("summary") or rec.get("details") or "")[:300],
                         _severity(rec), json.dumps(rec.get("aliases") or []),
                         rec.get("modified", "")))
            for a in rec.get("affected") or []:
                pkg = a.get("package") or {}
                if pkg.get("ecosystem") != eco or not pkg.get("name"):
                    continue
                con.execute("INSERT INTO affected VALUES (?,?,?,?,?)",
                            (eco, _norm(eco, pkg["name"]), vid, json.dumps(a.get("ranges") or []),
                             json.dumps(a.get("versions") or [])))
            n += 1
        counts[eco] = n
    for cve in sorted(kev or []):
        con.execute("INSERT OR IGNORE INTO kev VALUES (?)", (cve,))
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    con.execute("INSERT OR REPLACE INTO meta VALUES ('built_at', ?)", (now,))
    con.execute("INSERT OR REPLACE INTO meta VALUES ('ecosystems', ?)", (",".join(zips),))
    con.execute("INSERT OR REPLACE INTO meta VALUES ('kev', ?)", ("yes" if kev else "no",))
    con.commit()
    con.close()
    tmp.replace(db_path)
    return counts


def update_db(db_path: Path, ecosystems: list[str], http, with_kev: bool = True,
              echo=lambda s: None) -> dict:
    """Download the OSV exports (and KEV) and rebuild the index. The only network step."""
    zips: dict[str, Path] = {}
    tmpdir = Path(tempfile.mkdtemp(prefix="vigil-osv-"))
    try:
        for eco in ecosystems:
            url = OSV_URL.format(eco=eco)
            echo(f"Downloading {url}")
            dest = tmpdir / f"{eco}.zip"
            with http.stream("GET", url, timeout=600) as resp:
                resp.raise_for_status()
                with dest.open("wb") as fh:
                    for chunk in resp.iter_bytes():
                        fh.write(chunk)
            zips[eco] = dest
        kev: set[str] | None = None
        if with_kev:
            echo(f"Downloading {KEV_URL}")
            try:
                r = http.get(KEV_URL, timeout=120)
                r.raise_for_status()
                kev = {v.get("cveID") for v in r.json().get("vulnerabilities", [])
                       if v.get("cveID")}
            except Exception as exc:     # KEV is enrichment only
                echo(f"KEV not available ({type(exc).__name__}); continuing without it.")
        echo("Building the local index")
        return build_index(db_path, zips, kev)
    finally:
        for p in tmpdir.glob("*"):
            p.unlink()
        tmpdir.rmdir()


@dataclass
class Advisory:
    id: str
    summary: str
    severity: str
    aliases: list[str]
    fixed: list[str]
    kev: bool

    @property
    def malicious(self) -> bool:
        return self.id.startswith("MAL-")


class OsvIndex:
    def __init__(self, db_path: Path):
        self.con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        self.con.row_factory = sqlite3.Row
        self._kev = {r["cve"] for r in self.con.execute("SELECT cve FROM kev")}

    def close(self) -> None:
        self.con.close()

    def meta(self, key: str) -> str:
        r = self.con.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return r["value"] if r else ""

    def age_days(self) -> float | None:
        built = self.meta("built_at")
        if not built:
            return None
        try:
            dt = datetime.fromisoformat(built)
        except ValueError:
            return None
        return (datetime.now(timezone.utc) - dt).total_seconds() / 86400

    def ecosystems(self) -> set[str]:
        return {e for e in self.meta("ecosystems").split(",") if e}

    def query(self, ecosystem: str, name: str, version: str) -> list[Advisory]:
        rows = self.con.execute(
            "SELECT a.vuln_id, a.ranges, a.versions, v.summary, v.severity, v.aliases "
            "FROM affected a JOIN vulns v ON v.id = a.vuln_id WHERE a.ecosystem=? AND a.name=?",
            (ecosystem, _norm(ecosystem, name))).fetchall()
        out: dict[str, Advisory] = {}
        for r in rows:
            ranges, versions = json.loads(r["ranges"]), json.loads(r["versions"])
            try:
                hit = affected(ecosystem, version, ranges, versions)
            except (TypeError, ValueError):
                hit = False
            if not hit:
                continue
            aliases = json.loads(r["aliases"])
            prev = out.get(r["vuln_id"])
            fixed = fixed_versions(ecosystem, version, ranges)
            if prev:
                prev.fixed = sorted(set(prev.fixed) | set(fixed), key=lambda x: vkey(ecosystem, x))
                continue
            out[r["vuln_id"]] = Advisory(r["vuln_id"], r["summary"], r["severity"], aliases,
                                         fixed, any(a in self._kev for a in aliases))
        return list(out.values())

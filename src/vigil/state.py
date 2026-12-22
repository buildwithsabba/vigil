"""Local SQLite state: seen findings, verified scope, and a tamper-evident audit log."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .models import Finding

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    fingerprint TEXT PRIMARY KEY,
    source TEXT, key TEXT, severity INTEGER, title TEXT, asset TEXT,
    detail TEXT, url TEXT, first_seen TEXT, last_seen TEXT,
    status TEXT NOT NULL DEFAULT 'open', status_note TEXT, status_at TEXT
);
CREATE TABLE IF NOT EXISTS scope (
    domain TEXT PRIMARY KEY, token TEXT NOT NULL, verified_at TEXT, method TEXT
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT, action TEXT, target TEXT, data TEXT, prev_hash TEXT, hash TEXT
);
CREATE TABLE IF NOT EXISTS assets (
    host TEXT PRIMARY KEY, domain TEXT, source TEXT, first_seen TEXT, last_seen TEXT
);
CREATE TABLE IF NOT EXISTS outbox (
    channel TEXT, fingerprint TEXT, PRIMARY KEY (channel, fingerprint)
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""


# Triage states. A finding starts "open"; a human marks it "resolved" (fixed) or
# "ignored" (does not concern us), or hands it to their tech ("escalated", from the
# Telegram "Send to tech" button). The status sticks across runs until reopened.
STATUSES = ("open", "resolved", "ignored", "escalated")
MIN_PREFIX = 6
SHORT_FP = 8
_HEX = re.compile(r"^[0-9a-f]+$")

# Columns added after v0.1.0. Existing databases get them via ALTER TABLE.
_FINDING_MIGRATIONS = {
    "status": "TEXT NOT NULL DEFAULT 'open'",
    "status_note": "TEXT",
    "status_at": "TEXT",
}


class FindingNotFound(LookupError):
    """No finding matches the given fingerprint or prefix."""


class AmbiguousFingerprint(LookupError):
    """A prefix matches more than one finding."""


def short_fp(fingerprint: str) -> str:
    return fingerprint[:SHORT_FP]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def row_to_finding(row: sqlite3.Row) -> Finding:
    """Rebuild a Finding from a findings row (for formatting and urgency)."""
    from .models import Severity

    return Finding(source=row["source"] or "", key=row["key"] or "",
                   severity=Severity(int(row["severity"])), title=row["title"] or "",
                   asset=row["asset"] or "", detail=row["detail"] or "", url=row["url"] or "")


class State:
    def __init__(self, state_dir: Path, threadsafe: bool = False):
        state_dir.mkdir(parents=True, exist_ok=True)
        # threadsafe=True lets the long-running sensor write from HTTP request
        # threads; the SensorSink serialises those writes behind its own lock.
        self.db = sqlite3.connect(state_dir / "vigil.db", check_same_thread=not threadsafe)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self._migrate()

    def _migrate(self) -> None:
        """Add columns introduced after the first release. Never drops data."""
        have = {r["name"] for r in self.db.execute("PRAGMA table_info(findings)")}
        for col, decl in _FINDING_MIGRATIONS.items():
            if col not in have:
                self.db.execute(f"ALTER TABLE findings ADD COLUMN {col} {decl}")
        self.db.commit()

    # --- findings -------------------------------------------------------
    def record(self, findings: list[Finding]) -> list[Finding]:
        """Store findings; return only those never seen before.

        A finding already in the database keeps its triage status: a resolved or
        ignored one is never reopened (or re-reported) because a source emits it again.
        """
        new = []
        for f in findings:
            row = self.db.execute(
                "SELECT 1 FROM findings WHERE fingerprint=?", (f.fingerprint,)
            ).fetchone()
            if row:
                self.db.execute(
                    "UPDATE findings SET last_seen=? WHERE fingerprint=?", (_now(), f.fingerprint)
                )
                continue
            self.db.execute(
                "INSERT INTO findings(fingerprint, source, key, severity, title, asset,"
                " detail, url, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (f.fingerprint, f.source, f.key, int(f.severity), f.title, f.asset,
                 f.detail, f.url, _now(), _now()),
            )
            new.append(f)
        self.db.commit()
        return new

    # --- alerts not delivered yet ----------------------------------------
    def queue_alerts(self, channel: str, fingerprints: list[str]) -> None:
        self.db.executemany("INSERT OR IGNORE INTO outbox VALUES (?,?)",
                            [(channel, fp) for fp in fingerprints])
        self.db.commit()

    def alerts_sent(self, channel: str, fingerprints: list[str]) -> None:
        self.db.executemany("DELETE FROM outbox WHERE channel=? AND fingerprint=?",
                            [(channel, fp) for fp in fingerprints])
        self.db.commit()

    def unsent_alerts(self, channel: str) -> list[Finding]:
        """Findings still open whose alert never reached `channel`."""
        rows = self.db.execute(
            "SELECT f.* FROM outbox o JOIN findings f USING (fingerprint) "
            "WHERE o.channel=? AND f.status='open' ORDER BY f.severity DESC", (channel,)).fetchall()
        return [row_to_finding(r) for r in rows]

    # --- small settings Vigil keeps for itself (JSON values) ---------------
    def get_meta(self, key: str, default=None):
        row = self.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return json.loads(row["value"]) if row else default

    def set_meta(self, key: str, value) -> None:
        self.db.execute("INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET "
                        "value=excluded.value", (key, json.dumps(value)))
        self.db.commit()

    # --- triage ---------------------------------------------------------
    def list_findings(self, status: str | tuple[str, ...] = "open") -> list[sqlite3.Row]:
        """Findings with their triage status, most severe and most recent first.

        `status` is one of STATUSES, a tuple of them, or "all".
        """
        sql = "SELECT * FROM findings"
        args: tuple = ()
        if status != "all":
            wanted = (status,) if isinstance(status, str) else tuple(status)
            if not wanted or any(s not in STATUSES for s in wanted):
                raise ValueError(f"status must be one of {', '.join(STATUSES)} or all")
            sql += f" WHERE status IN ({','.join('?' * len(wanted))})"
            args = wanted
        sql += " ORDER BY severity DESC, last_seen DESC, fingerprint"
        return self.db.execute(sql, args).fetchall()

    def status_of(self, fingerprint: str) -> str | None:
        row = self.db.execute(
            "SELECT status FROM findings WHERE fingerprint=?", (fingerprint,)
        ).fetchone()
        return row["status"] if row else None

    def get(self, prefix: str) -> sqlite3.Row:
        """The finding row for a full fingerprint or a unique prefix."""
        fp = self.resolve_fingerprint(prefix)
        return self.db.execute("SELECT * FROM findings WHERE fingerprint=?", (fp,)).fetchone()

    def resolve_fingerprint(self, prefix: str) -> str:
        """Expand a full fingerprint or a unique prefix (at least 6 hex chars)."""
        p = (prefix or "").strip().lower()
        if len(p) < MIN_PREFIX or not _HEX.match(p):
            raise ValueError(
                f"fingerprint must be at least {MIN_PREFIX} hexadecimal characters, got {prefix!r}")
        rows = self.db.execute(
            "SELECT fingerprint FROM findings WHERE substr(fingerprint, 1, ?) = ? LIMIT 2",
            (len(p), p),
        ).fetchall()
        if not rows:
            raise FindingNotFound(f"no finding matches {p}")
        if len(rows) > 1:
            raise AmbiguousFingerprint(f"{p} matches more than one finding; use more characters")
        return rows[0]["fingerprint"]

    def set_status(self, prefix: str, status: str, note: str = "",
                   via: str = "cli", actor: str = "") -> sqlite3.Row:
        """Set a finding's triage status and record the change in the audit log."""
        if status not in STATUSES:
            raise ValueError(f"status must be one of {', '.join(STATUSES)}")
        fp = self.resolve_fingerprint(prefix)
        before = self.status_of(fp)
        note = (note or "")[:500]
        self.db.execute(
            "UPDATE findings SET status=?, status_note=?, status_at=? WHERE fingerprint=?",
            (status, note or None, _now(), fp),
        )
        self.db.commit()
        data = {"from": before, "to": status, "via": via}
        if note:
            data["note"] = note
        if actor:
            data["actor"] = actor
        self.audit("finding.status", fp, data)
        return self.db.execute("SELECT * FROM findings WHERE fingerprint=?", (fp,)).fetchone()

    def resolve_missing(self, source: str, asset: str, current: set[str], note: str,
                        via: str = "code-check", covered=lambda row: True) -> list[str]:
        """Mark open/escalated findings of `source` + `asset` that are no longer reported as
        resolved (audit-logged). For sources with a clear "fixed" state, like code-check.
        `covered(row)` says whether this run could have reported the finding at all."""
        rows = self.db.execute(
            "SELECT * FROM findings WHERE source=? AND asset=? "
            "AND status IN ('open', 'escalated')", (source, asset)).fetchall()
        gone = [r["fingerprint"] for r in rows
                if r["fingerprint"] not in current and covered(r)]
        for fp in gone:
            self.set_status(fp, "resolved", note=note, via=via)
        return gone

    # --- assets (discovered hosts) ---------------------------------------
    def record_assets(self, items: list[tuple[str, str, str]]) -> list[str]:
        """Store (host, domain, source) rows; return hosts never seen before."""
        new = []
        for host, domain, source in items:
            row = self.db.execute("SELECT 1 FROM assets WHERE host=?", (host,)).fetchone()
            if row:
                self.db.execute("UPDATE assets SET last_seen=? WHERE host=?", (_now(), host))
                continue
            self.db.execute(
                "INSERT INTO assets(host, domain, source, first_seen, last_seen) VALUES (?,?,?,?,?)",
                (host, domain, source, _now(), _now()),
            )
            new.append(host)
        self.db.commit()
        return new

    def known_assets(self) -> list[str]:
        rows = self.db.execute("SELECT host FROM assets ORDER BY host").fetchall()
        return [r["host"] for r in rows]

    # --- scope ------------------------------------------------------------
    def scope_row(self, domain: str) -> sqlite3.Row | None:
        return self.db.execute("SELECT * FROM scope WHERE domain=?", (domain,)).fetchone()

    def set_token(self, domain: str, token: str) -> None:
        self.db.execute(
            "INSERT INTO scope(domain, token) VALUES(?,?) ON CONFLICT(domain) DO NOTHING",
            (domain, token),
        )
        self.db.commit()

    def mark_verified(self, domain: str, method: str) -> None:
        self.db.execute(
            "UPDATE scope SET verified_at=?, method=? WHERE domain=?", (_now(), method, domain)
        )
        self.db.commit()

    def mark_unverified(self, domain: str) -> None:
        self.db.execute("UPDATE scope SET verified_at=NULL, method=NULL WHERE domain=?", (domain,))
        self.db.commit()

    # --- audit log (hash chain: editing any row breaks every later hash) -----
    def audit(self, action: str, target: str, data: dict | None = None) -> None:
        last = self.db.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev = last["hash"] if last else "genesis"
        ts, payload = _now(), json.dumps(data or {}, sort_keys=True)
        digest = hashlib.sha256(f"{prev}|{ts}|{action}|{target}|{payload}".encode()).hexdigest()
        self.db.execute(
            "INSERT INTO audit(ts, action, target, data, prev_hash, hash) VALUES (?,?,?,?,?,?)",
            (ts, action, target, payload, prev, digest),
        )
        self.db.commit()

    def verify_audit(self) -> bool:
        prev = "genesis"
        for r in self.db.execute("SELECT * FROM audit ORDER BY id"):
            expect = hashlib.sha256(
                f"{prev}|{r['ts']}|{r['action']}|{r['target']}|{r['data']}".encode()
            ).hexdigest()
            if r["prev_hash"] != prev or r["hash"] != expect:
                return False
            prev = r["hash"]
        return True

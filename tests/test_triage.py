"""Triage: finding status in state, CLI, report ids, and the Telegram buttons/listener."""

from __future__ import annotations

import json
import sqlite3

import httpx
import pytest
from typer.testing import CliRunner

import vigil.notify as notify
from vigil import report, telegram
from vigil.cli import app
from vigil.config import NotifyConfig
from vigil.models import Finding, Severity
from vigil.runner import RunResult
from vigil.state import AmbiguousFingerprint, FindingNotFound, State

CHAT = "424242"
TOKEN = "123456:SECRET-TOKEN-VALUE"


def _f(key: str, sev: Severity = Severity.HIGH, source: str = "test") -> Finding:
    return Finding(source=source, key=key, severity=sev, title=f"Title {key}", asset="acme.com")


@pytest.fixture
def state(tmp_path):
    return State(tmp_path / ".vigil")


def _audit(state):
    return [dict(r) for r in state.db.execute("SELECT * FROM audit WHERE action='finding.status'")]


# --- state ----------------------------------------------------------------------
def test_new_findings_are_open(state):
    state.record([_f("a"), _f("b")])
    assert {r["status"] for r in state.list_findings("all")} == {"open"}
    assert len(state.list_findings("open")) == 2
    assert state.list_findings("resolved") == []


def test_migrates_old_database_without_losing_rows(tmp_path):
    d = tmp_path / ".vigil"
    d.mkdir()
    db = sqlite3.connect(d / "vigil.db")
    db.executescript("""
        CREATE TABLE findings (fingerprint TEXT PRIMARY KEY, source TEXT, key TEXT,
            severity INTEGER, title TEXT, asset TEXT, detail TEXT, url TEXT,
            first_seen TEXT, last_seen TEXT);
        INSERT INTO findings VALUES ('abcdef0123456789abcdef01','kev','k',4,'Old one','x:y',
            '','','2026-01-01','2026-01-01');
    """)
    db.commit()
    db.close()
    s = State(d)
    cols = {r["name"] for r in s.db.execute("PRAGMA table_info(findings)")}
    assert {"status", "status_note", "status_at"} <= cols
    rows = s.list_findings("all")
    assert len(rows) == 1 and rows[0]["title"] == "Old one" and rows[0]["status"] == "open"
    # migration is idempotent
    State(d)
    s.set_status("abcdef", "ignored")
    assert State(d).status_of("abcdef0123456789abcdef01") == "ignored"


def test_set_status_by_prefix_and_audit(state):
    f = _f("a")
    state.record([f])
    row = state.set_status(f.fingerprint[:6], "ignored", note="we do not run Next.js")
    assert row["status"] == "ignored" and row["status_note"] == "we do not run Next.js"
    assert row["status_at"]
    entries = _audit(state)
    assert len(entries) == 1 and entries[0]["target"] == f.fingerprint
    data = json.loads(entries[0]["data"])
    assert data == {"from": "open", "to": "ignored", "via": "cli", "note": "we do not run Next.js"}
    state.set_status(f.fingerprint, "open")
    assert state.status_of(f.fingerprint) == "open"
    assert len(_audit(state)) == 2 and state.verify_audit()


def test_prefix_rules(state):
    state.record([_f("a")])
    with pytest.raises(ValueError):
        state.resolve_fingerprint("abc")          # too short
    with pytest.raises(ValueError):
        state.resolve_fingerprint("zzzzzz")       # not hex
    fp = state.list_findings()[0]["fingerprint"]
    missing = "ffffff" if not fp.startswith("ffffff") else "000000"
    with pytest.raises(FindingNotFound):
        state.resolve_fingerprint(missing)
    assert state.resolve_fingerprint(fp[:6].upper()) == fp   # case-insensitive
    with pytest.raises(ValueError):
        state.set_status(state.list_findings()[0]["fingerprint"], "deleted")


def test_ambiguous_prefix(state):
    for fp in ("aaaaaa111111111111111111", "aaaaaa222222222222222222"):
        state.db.execute("INSERT INTO findings(fingerprint, severity, title) VALUES (?,?,?)",
                         (fp, 3, fp))
    state.db.commit()
    with pytest.raises(AmbiguousFingerprint):
        state.set_status("aaaaaa", "resolved")
    assert state.resolve_fingerprint("aaaaaa1") == "aaaaaa111111111111111111"
    assert _audit(state) == []


def test_record_does_not_reopen(state):
    f = _f("a")
    state.record([f])
    state.set_status(f.fingerprint, "resolved")
    assert [x.key for x in state.record([f, _f("b")])] == ["b"]
    assert state.status_of(f.fingerprint) == "resolved"
    assert [r["title"] for r in state.list_findings("open")] == ["Title b"]


# --- report ------------------------------------------------------------------------
def test_report_shows_short_id():
    f = _f("a")
    md = report.markdown("acme", RunResult(domains=["acme.com"], new=[f]))
    assert f"id {f.fingerprint[:8]}" in md and "vigil findings resolve" in md


# --- CLI ---------------------------------------------------------------------------
@pytest.fixture
def cli_state(tmp_path, monkeypatch):
    d = tmp_path / "state"
    monkeypatch.setenv("VIGIL_STATE_DIR", str(d))
    s = State(d)
    s.record([_f("nextjs", Severity.CRITICAL), _f("cert", Severity.LOW)])
    return s


runner = CliRunner()


def _fp(s, title):
    return next(r["fingerprint"] for r in s.list_findings("all") if r["title"] == title)


def test_cli_list_and_triage(cli_state, tmp_path):
    cfg = str(tmp_path / "missing.yaml")
    r = runner.invoke(app, ["findings", "--config", cfg])
    assert r.exit_code == 0, r.output
    assert "Title nextjs" in r.output and "critical" in r.output and "open" in r.output
    fp = _fp(cli_state, "Title nextjs")
    assert fp[:8] in r.output

    r = runner.invoke(app, ["findings", "ignore", fp[:8], "--note", "not used", "--config", cfg])
    assert r.exit_code == 0, r.output
    assert "ignored" in r.output

    r = runner.invoke(app, ["findings", "--config", cfg])
    assert "Title nextjs" not in r.output and "Title cert" in r.output
    r = runner.invoke(app, ["findings", "--status", "ignored", "--config", cfg])
    assert "Title nextjs" in r.output and "Title cert" not in r.output
    r = runner.invoke(app, ["findings", "--status", "all", "--config", cfg])
    assert "Title nextjs" in r.output and "Title cert" in r.output

    r = runner.invoke(app, ["findings", "reopen", fp[:8], "--config", cfg])
    assert r.exit_code == 0
    r = runner.invoke(app, ["findings", "resolve", fp, "--config", cfg])
    assert r.exit_code == 0
    s = State(tmp_path / "state")
    assert s.status_of(fp) == "resolved"
    assert [json.loads(e["data"])["to"] for e in _audit(s)] == ["ignored", "open", "resolved"]


def test_cli_errors(cli_state, tmp_path):
    cfg = str(tmp_path / "missing.yaml")
    r = runner.invoke(app, ["findings", "resolve", "abc", "--config", cfg])
    assert r.exit_code == 1
    r = runner.invoke(app, ["findings", "--status", "bogus", "--config", cfg])
    assert r.exit_code == 2


# --- Telegram: sending ---------------------------------------------------------------
class FakeClient:
    """Records Telegram API calls; replies from a queue per method."""

    def __init__(self, replies=None):
        self.calls: list[tuple[str, dict]] = []
        self.replies = replies or {}

    def post(self, url, json=None, timeout=None):
        method = url.rsplit("/", 1)[-1]
        self.calls.append((method, json))
        queue = self.replies.get(method)
        if queue:
            item = queue.pop(0)
            if isinstance(item, Exception):
                raise item
            return item
        return httpx.Response(200, json={"ok": True, "result": True})

    def close(self):
        pass

    def methods(self):
        return [m for m, _ in self.calls]


def test_parse_callback_strict():
    fp = "0123456789ab"
    assert telegram.parse_callback(f"v1:r:{fp}") == ("resolved", fp)
    assert telegram.parse_callback(f"v1:i:{fp}") == ("ignored", fp)
    assert telegram.parse_callback(f"v1:o:{fp}") == ("open", fp)
    for bad in (f"v1:x:{fp}", f"v2:r:{fp}", f"v1:r:{fp}0", f"v1:r:{fp[:-1]}",
                f"v1:r:{fp.upper()}", f"v1:r:{fp}\n", f" v1:r:{fp}", "v1:r:;rm -rf /",
                None, 5, ""):
        assert telegram.parse_callback(bad) is None, bad
    assert len(telegram.callback_data("resolved", "f" * 24).encode()) <= 64


def test_send_alert_buttons_capped():
    fs = [_f(str(i)) for i in range(10)]
    c = FakeClient()
    telegram.send_alert(TOKEN, CHAT, "report", fs, client=c)
    method, payload = c.calls[0]
    assert method == "sendMessage" and payload["chat_id"] == CHAT
    rows = payload["reply_markup"]["inline_keyboard"]
    assert len(rows) == 8
    assert rows[0][0]["callback_data"] == f"v1:r:{fs[0].fingerprint[:12]}"
    assert rows[0][1]["callback_data"] == f"v1:i:{fs[0].fingerprint[:12]}"
    assert "vigil findings" in payload["text"]


def test_send_alert_error_hides_token():
    c = FakeClient({"sendMessage": [httpx.Response(401, json={"ok": False,
                                                             "description": f"bad {TOKEN}"})]})
    with pytest.raises(telegram.TelegramError) as ei:
        telegram.send_alert(TOKEN, CHAT, "x", [], client=c)
    assert TOKEN not in str(ei.value) and "401" in str(ei.value)


def test_deliver_passes_findings(monkeypatch):
    seen = {}
    monkeypatch.setattr(notify, "send_alert",
                        lambda token, chat, text, findings, **kw: seen.update(findings=findings, **kw))
    cfg = NotifyConfig(telegram_bot_token=TOKEN, telegram_chat_id=CHAT)
    done = notify.deliver("x", cfg, has_news=True, findings=[_f("a")], org="Acme")
    assert "telegram" in done and [f.key for f in seen["findings"]] == ["a"]
    assert seen["org"] == "Acme"


# --- Telegram: listener -----------------------------------------------------------------
def _cb(data, chat_id=CHAT, fp=None, cb_id="cb1"):
    markup = telegram.keyboard([fp]) if fp else None
    msg = {"message_id": 7, "chat": {"id": int(chat_id)}}
    if markup:
        msg["reply_markup"] = markup
    return {"update_id": 100, "callback_query": {"id": cb_id, "data": data,
                                                 "from": {"id": 99}, "message": msg}}


def _listener(state, tmp_path, client):
    return telegram.Listener(TOKEN, CHAT, state, tmp_path / "telegram.offset",
                             client=client, sleep=lambda s: None)


def test_callback_sets_status_and_edits_keyboard(state, tmp_path):
    f = _f("nextjs")
    state.record([f])
    c = FakeClient()
    lst = _listener(state, tmp_path, c)
    out = lst.handle_update(_cb(f"v1:i:{f.fingerprint[:12]}", fp=f.fingerprint))
    assert out == "ignored" and state.status_of(f.fingerprint) == "ignored"
    assert c.methods() == ["answerCallbackQuery", "editMessageReplyMarkup"]
    row = c.calls[1][1]["reply_markup"]["inline_keyboard"][0]
    assert "not relevant" in row[0]["text"] and row[1]["callback_data"].startswith("v1:o:")
    data = json.loads(_audit(state)[0]["data"])
    assert data["via"] == "telegram" and data["actor"] == "telegram:99"


def test_callback_from_other_chat_is_ignored(state, tmp_path, caplog):
    f = _f("a")
    state.record([f])
    c = FakeClient()
    out = _listener(state, tmp_path, c).handle_update(
        _cb(f"v1:r:{f.fingerprint[:12]}", chat_id="1337"))
    assert out == "unauthorized"
    assert state.status_of(f.fingerprint) == "open"
    assert c.calls == [] and _audit(state) == []
    assert "unauthorized" in caplog.text


def test_callback_without_message_is_ignored(state, tmp_path):
    f = _f("a")
    state.record([f])
    c = FakeClient()
    u = {"update_id": 1, "callback_query": {"id": "x", "data": f"v1:r:{f.fingerprint[:12]}"}}
    assert _listener(state, tmp_path, c).handle_update(u) == "unauthorized"
    assert state.status_of(f.fingerprint) == "open" and c.calls == []


def test_invalid_and_unknown_callbacks(state, tmp_path):
    state.record([_f("a")])
    c = FakeClient()
    lst = _listener(state, tmp_path, c)
    assert lst.handle_update(_cb("v1:r:$(reboot)")) == "invalid"
    assert lst.handle_update(_cb("v1:r:000000000000")) == "unknown"
    assert all(m == "answerCallbackQuery" for m in c.methods())


def test_open_command(state, tmp_path):
    state.record([_f("a", Severity.CRITICAL)])
    c = FakeClient()
    lst = _listener(state, tmp_path, c)
    msg = {"update_id": 5, "message": {"text": "/open", "chat": {"id": int(CHAT)}}}
    assert lst.handle_update(msg) == "open-list"
    method, payload = c.calls[0]
    assert method == "sendMessage" and "Title a" in payload["text"]
    assert payload["reply_markup"]["inline_keyboard"]
    other = {"update_id": 6, "message": {"text": "/open", "chat": {"id": 1}}}
    assert lst.handle_update(other) == "unauthorized"
    assert lst.handle_update({"update_id": 7, "message": {"text": "rm -rf /",
                                                          "chat": {"id": int(CHAT)}}}) == "skipped"
    assert len(c.calls) == 1


def test_poll_persists_offset_and_backs_off(state, tmp_path):
    f = _f("a")
    state.record([f])
    upd = _cb(f"v1:r:{f.fingerprint[:12]}")
    upd["update_id"] = 41
    c = FakeClient({"getUpdates": [
        httpx.ConnectError("boom"),
        httpx.Response(200, json={"ok": True, "result": [upd]}),
    ]})
    slept = []
    lst = telegram.Listener(TOKEN, CHAT, state, tmp_path / "telegram.offset",
                            client=c, sleep=slept.append)
    polls = iter([False, False, True])
    lst.run_forever(should_stop=lambda: next(polls))
    assert slept == [2]
    assert state.status_of(f.fingerprint) == "resolved"
    assert (tmp_path / "telegram.offset").read_text() == "42"
    # a new listener resumes from the stored offset
    c2 = FakeClient({"getUpdates": [httpx.Response(200, json={"ok": True, "result": []})]})
    lst2 = telegram.Listener(TOKEN, CHAT, state, tmp_path / "telegram.offset", client=c2)
    lst2.poll_once()
    assert c2.calls[0][1]["offset"] == 42

"""Urgency bar and the "Send to tech" escalation (all Telegram HTTP faked)."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import httpx
import pytest
import yaml
from typer.testing import CliRunner

import vigil.notify as notify
from vigil import config as cfgmod
from vigil import report, telegram
from vigil import telegram_setup as ts
from vigil.cli import app
from vigil.config import NotifyConfig
from vigil.models import Finding, Severity
from vigil.runner import RunResult
from vigil.state import State
from vigil.urgency import LEVELS, level, urgency

CHAT = "424242"
TECH = "777"
TOKEN = "123456789:AAH-secret-token-value-0123456789abcd"
AT = datetime(2026, 12, 21, 14, 32, tzinfo=timezone.utc)


class FakeClient:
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
        return httpx.Response(200, json={"ok": True, "result": [] if method == "getUpdates"
                                         else True})

    def close(self):
        pass

    def methods(self):
        return [m for m, _ in self.calls]

    def sent(self):
        return [p for m, p in self.calls if m == "sendMessage"]


def ok(result):
    return httpx.Response(200, json={"ok": True, "result": result})


def lookalike(sev=Severity.HIGH):
    return Finding("ct-lookalike", "acme-login.com", sev, "Lookalike certificate: acme-login.com",
                   "acme.com", "A TLS certificate for acme-login.com was issued.",
                   "https://crt.sh/?q=acme-login.com")


def cert():
    return Finding("ct-lookalike", "cert:abc:vpn.acme.com", Severity.LOW,
                   "New certificate for vpn.acme.com", "vpn.acme.com", "detail", "")


def kev(sev=Severity.HIGH, detail="CISA lists it. EPSS: n/a."):
    return Finding("kev-exposure", "CVE-2024-21762:fortinet:fortios", sev,
                   "CVE-2024-21762 exploited in the wild: Fortinet FortiOS", "fortinet:fortios",
                   detail, "https://nvd.nist.gov/vuln/detail/CVE-2024-21762")


# --- urgency rules ------------------------------------------------------------------
@pytest.mark.parametrize("finding, want", [
    (lookalike(Severity.HIGH), 5),
    (lookalike(Severity.MEDIUM), 4),
    (cert(), 2),
    (kev(Severity.CRITICAL), 5),
    (kev(Severity.HIGH), 4),
    (kev(Severity.HIGH, "Version check: You run 7.0.1; fixed in 7.0.14 (per NVD). Update."), 5),
    (kev(Severity.HIGH, "Version check: You run 7.0.1, which is inside a vulnerable range "
                        "with no fixed version given (per NVD)."), 5),
    (kev(Severity.HIGH, "Version check: You run 7.0.1; NVD's version ranges for this product "
                        "could not be compared with it with certainty."), 4),
    (kev(Severity.HIGH, "Version check: `version: auto` could not detect the installed "
                        "version on this machine, so it was not checked."), 4),
    (Finding("deception", "deception:1.2.3.4:d", Severity.MEDIUM,
             "Decoy activity from 1.2.3.4 (canary triggered)", "1.2.3.4"), 5),
    (Finding("deception", "deception:1.2.3.4:d", Severity.CRITICAL, "Decoy activity", "x"), 5),
    (Finding("deception", "deception:1.2.3.4:d", Severity.HIGH, "Decoy activity", "x"), 4),
    (Finding("deception", "deception:1.2.3.4:d", Severity.MEDIUM, "Decoy activity", "x"), 3),
    (Finding("breach-exposure", "acme.com:X", Severity.CRITICAL, "t", "acme.com"), 5),
    (Finding("breach-exposure", "acme.com:X", Severity.HIGH, "t", "acme.com"), 4),
    (Finding("breach-exposure", "acme.com:X", Severity.MEDIUM, "t", "acme.com"), 3),
    (Finding("discovery", "a.acme.com", Severity.LOW, "t", "a.acme.com"), 3),
    (Finding("exposure", "h:t", Severity.CRITICAL, "t", "h"), 5),
    (Finding("exposure", "h:t", Severity.MEDIUM, "t", "h"), 3),
    (Finding("exposure", "h:t", Severity.INFO, "t", "h"), 2),
    (Finding("new-source", "k", Severity.LOW, "t", "a"), 2),
])
def test_urgency_rules(finding, want):
    assert level(finding) == want
    n, text = urgency(finding)
    assert n == want and text == f"{LEVELS[want][0]} {LEVELS[want][1]}"


def test_urgency_labels():
    assert urgency(lookalike())[1] == "🟥🟥🟥🟥🟥 Act today"
    assert urgency(lookalike(Severity.MEDIUM))[1] == "🟧🟧🟧🟧⬜ Check this week"
    assert urgency(Finding("discovery", "a", Severity.LOW, "t", "a"))[1] == \
        "🟨🟨🟨⬜⬜ Look when you can"
    assert urgency(cert())[1] == "🟨🟨⬜⬜⬜ Probably fine, just FYI"


# --- where the bar shows up ---------------------------------------------------------
def test_card_has_bar_under_object_line():
    text, fps = telegram.format_alert([cert(), lookalike()], org="Acme")
    lines = text.splitlines()
    i = lines.index("<code>acme-login.com</code>")
    assert lines[i + 1] == "🟥🟥🟥🟥🟥 <b>Act today</b>"
    j = lines.index("<code>vpn.acme.com</code>")
    assert lines[j + 1] == "🟨🟨⬜⬜⬜ <b>Probably fine, just FYI</b>"
    assert fps == [lookalike().fingerprint, cert().fingerprint]


def test_alert_sorted_by_urgency_header_keeps_worst_severity():
    # A MEDIUM canary trip (urgency 5) goes before a HIGH KEV (urgency 4); the header
    # dot still shows the worst severity in the message.
    canary = Finding("deception", "deception:1.2.3.4:d", Severity.MEDIUM,
                     "Decoy activity from 1.2.3.4 (canary triggered)", "1.2.3.4")
    text, fps = telegram.format_alert([kev(Severity.HIGH), canary])
    assert fps == [canary.fingerprint, kev().fingerprint]
    assert text.startswith("🔴 <b>Vigil · 2 new signals</b>")


def test_report_and_cli_show_urgency(tmp_path, monkeypatch):
    md = report.markdown("acme", RunResult(domains=["acme.com"], new=[lookalike()]))
    assert "   🟥🟥🟥🟥🟥 Act today" in md
    d = tmp_path / "state"
    monkeypatch.setenv("VIGIL_STATE_DIR", str(d))
    s = State(d)
    s.record([lookalike(), cert()])
    s.set_status(cert().fingerprint, "escalated", note="sent to Marco")
    cfg = str(tmp_path / "missing.yaml")
    r = CliRunner().invoke(app, ["findings", "--config", cfg])
    assert r.exit_code == 0 and "🟥🟥🟥🟥🟥" in r.output and "vpn.acme.com" not in r.output
    r = CliRunner().invoke(app, ["findings", "--status", "escalated", "--config", cfg])
    assert r.exit_code == 0, r.output
    assert "escalated" in r.output and "vpn.acme.com" in r.output
    assert "acme-login.com" not in r.output and "🟨🟨⬜⬜⬜" in r.output


# --- keyboards ------------------------------------------------------------------------
def test_owner_buttons_with_tech():
    f, c = lookalike(), cert()
    kb = telegram.keyboard([f.fingerprint, c.fingerprint], tech=True,
                           levels={f.fingerprint: 5, c.fingerprint: 2})["inline_keyboard"]
    assert [[b["text"] for b in r] for r in kb] == [
        ["🆘 Send to tech", "✅ Done"], [f"🙈 Not relevant · {f.fingerprint[:8]}"],
        ["🆘 Send to tech", "✅ OK, it's ours"], [f"🙈 Not relevant · {c.fingerprint[:8]}"]]
    fp12 = f.fingerprint[:12]
    assert [b["callback_data"] for b in kb[0] + kb[1]] == [f"v1:t:{fp12}", f"v1:r:{fp12}",
                                                           f"v1:i:{fp12}"]
    for row in kb + telegram.tech_rows(f.fingerprint):
        for b in row:
            assert len(b["callback_data"].encode()) <= 64
            assert telegram.parse_callback(b["callback_data"])


def test_parse_new_actions():
    fp = "0123456789ab"
    assert telegram.parse_callback(f"v1:t:{fp}") == ("escalate", fp)
    assert telegram.parse_callback(f"v1:h:{fp}") == ("tech-handling", fp)
    assert telegram.parse_callback(f"v1:d:{fp}") == ("tech-resolved", fp)
    assert telegram.parse_callback(f"v1:x:{fp}") is None


def test_send_alert_with_and_without_tech():
    c = FakeClient()
    telegram.send_alert(TOKEN, CHAT, "r", [cert()], client=c)
    assert len(c.calls[0][1]["reply_markup"]["inline_keyboard"]) == 1   # unchanged layout
    c = FakeClient()
    telegram.send_alert(TOKEN, CHAT, "r", [cert()], client=c, tech=True)
    rows = c.calls[0][1]["reply_markup"]["inline_keyboard"]
    assert rows[0][1]["text"] == "✅ OK, it's ours"


def test_deliver_passes_tech(monkeypatch):
    seen = {}
    monkeypatch.setattr(notify, "send_alert", lambda *a, **kw: seen.update(kw))
    cfg = NotifyConfig(telegram_bot_token=TOKEN, telegram_chat_id=CHAT, tech_chat_id=TECH,
                       tech_name="Marco")
    notify.deliver("x", cfg, has_news=True, findings=[lookalike()])
    assert seen["tech"] is True and seen["tech_name"] == "Marco"
    notify.deliver("x", NotifyConfig(telegram_bot_token=TOKEN, telegram_chat_id=CHAT),
                   has_news=True, findings=[lookalike()])
    assert seen["tech"] is False


def test_update_keyboard_two_row_layout():
    f, g = lookalike(), cert()
    kb = telegram.keyboard([f.fingerprint, g.fingerprint], tech=True)
    new = telegram.update_keyboard(kb, f.fingerprint[:12], [[{"text": "X",
                                                              "callback_data": "v1:o:x"}]])
    rows = new["inline_keyboard"]
    assert rows[0] == [{"text": "X", "callback_data": "v1:o:x"}]
    assert rows[1:] == kb["inline_keyboard"][2:]


# --- listener: escalation ---------------------------------------------------------------
@pytest.fixture
def state(tmp_path):
    return State(tmp_path / ".vigil")


def _listener(state, tmp_path, client, tech=TECH):
    return telegram.Listener(TOKEN, CHAT, state, tmp_path / "off", client=client,
                             sleep=lambda s: None, tech_chat_id=tech, tech_name="Marco",
                             org="Acme", now=lambda: AT)


def _cb(action, f, chat=CHAT, first_name="Ann", markup=None):
    msg = {"message_id": 7, "chat": {"id": int(chat)}}
    if markup is not None:
        msg["reply_markup"] = markup
    frm = {"id": 99}
    if first_name:
        frm["first_name"] = first_name
    return {"update_id": 1, "callback_query": {
        "id": "cb", "data": f"v1:{action}:{f.fingerprint[:12]}", "from": frm, "message": msg}}


def _answers(c):
    return [p["text"] for m, p in c.calls if m == "answerCallbackQuery"]


def _audit(state):
    return [json.loads(r["data"]) for r in
            state.db.execute("SELECT data FROM audit WHERE action='finding.status' ORDER BY id")]


def test_send_to_tech(state, tmp_path):
    f = lookalike()
    state.record([f])
    c = FakeClient()
    lst = _listener(state, tmp_path, c)
    kb = telegram.keyboard([f.fingerprint], tech=True, levels={f.fingerprint: 5})
    assert lst.handle_update(_cb("t", f, markup=kb)) == "escalated"
    row = state.get(f.fingerprint)
    assert row["status"] == "escalated" and row["status_note"] == "sent to Marco"
    [to_tech] = c.sent()
    assert to_tech["chat_id"] == TECH and to_tech["parse_mode"] == "HTML"
    text = to_tech["text"]
    assert text.startswith("🆘 <b>Acme asked for help</b>\nSent by Ann at 14:32")
    assert "<b>Lookalike domain got a certificate</b>" in text
    assert "🟥🟥🟥🟥🟥 <b>Act today</b>" in text and "<b>Steps</b>\n1. " in text
    assert "registrar" in text and "<blockquote expandable>" in text
    assert telegram._tg_len(text) <= telegram.MAX_LEN
    assert [b["text"] for b in to_tech["reply_markup"]["inline_keyboard"][0]] == [
        "👍 I'll handle it", "✅ Resolved"]
    assert _answers(c) == ["Sent to Marco"]
    edit = next(p for m, p in c.calls if m == "editMessageReplyMarkup")
    assert edit["reply_markup"]["inline_keyboard"][0][0]["text"] == "🆘 Sent to Marco"
    assert _audit(state)[-1] == {"from": "open", "to": "escalated", "via": "telegram",
                                 "note": "sent to Marco", "actor": "telegram:99"}
    # a second tap does not send it again
    assert lst.handle_update(_cb("t", f)) == "already"
    assert len(c.sent()) == 1 and _answers(c)[-1] == "Already sent to Marco."


def test_send_to_tech_sender_fallback_and_html(state, tmp_path):
    f = Finding("x", "k", Severity.HIGH, "<b>evil</b>", "a&b", "d <i>x</i>")
    state.record([f])
    c = FakeClient()
    lst = telegram.Listener(TOKEN, CHAT, state, tmp_path / "off", client=c, tech_chat_id=TECH,
                            org="<Org>", org_contact_name="Giulia", now=lambda: AT)
    assert lst.handle_update(_cb("t", f, first_name="")) == "escalated"
    text = c.sent()[0]["text"]
    assert "Sent by Giulia at 14:32" in text and "&lt;Org&gt; asked for help" in text
    assert "<b>evil</b>" not in text and "&lt;b&gt;evil" in text
    assert _answers(c) == ["Sent to your tech"]


def test_send_to_tech_failure_keeps_open(state, tmp_path):
    f = lookalike()
    state.record([f])
    c = FakeClient({"sendMessage": [httpx.Response(403, json={"ok": False,
                                                             "description": "blocked"})]})
    assert _listener(state, tmp_path, c).handle_update(_cb("t", f)) == "error"
    assert state.status_of(f.fingerprint) == "open"
    assert "Could not reach Marco" in _answers(c)[0]


def test_send_to_tech_without_tech_chat(state, tmp_path):
    f = lookalike()
    state.record([f])
    c = FakeClient()
    assert _listener(state, tmp_path, c, tech="").handle_update(_cb("t", f)) == "no-tech"
    assert state.status_of(f.fingerprint) == "open" and c.sent() == []
    assert "telegram-setup --tech" in _answers(c)[0]


def test_tech_handles_then_resolves(state, tmp_path):
    f = lookalike()
    state.record([f])
    c = FakeClient()
    lst = _listener(state, tmp_path, c)
    lst.handle_update(_cb("t", f))
    tkb = {"inline_keyboard": telegram.tech_rows(f.fingerprint)}
    assert lst.handle_update(_cb("h", f, chat=TECH, markup=tkb)) == "tech-handling"
    row = state.get(f.fingerprint)
    assert row["status"] == "escalated" and row["status_note"] == "tech on it"
    owner = c.sent()[-1]
    assert owner["chat_id"] == CHAT
    assert owner["text"].startswith("✅ <b>Marco is on it:</b> Lookalike domain got a certificate")
    edit = [p for m, p in c.calls if m == "editMessageReplyMarkup"][-1]
    assert edit["chat_id"] == int(TECH)
    assert edit["reply_markup"]["inline_keyboard"][0][0]["text"] == "👍 You're on it"
    n = len(c.sent())
    assert lst.handle_update(_cb("h", f, chat=TECH)) == "already" and len(c.sent()) == n

    assert lst.handle_update(_cb("d", f, chat=TECH, markup=tkb)) == "tech-resolved"
    row = state.get(f.fingerprint)
    assert row["status"] == "resolved" and row["status_note"] == "resolved by tech"
    assert c.sent()[-1]["text"].startswith("✅ <b>Fixed by Marco:</b>")
    assert lst.handle_update(_cb("d", f, chat=TECH)) == "already"
    assert [a["to"] for a in _audit(state)] == ["escalated", "escalated", "resolved"]
    assert _audit(state)[1]["note"] == "tech on it"


def test_roles_are_enforced(state, tmp_path, caplog):
    f = lookalike()
    state.record([f])
    c = FakeClient()
    lst = _listener(state, tmp_path, c)
    # tech actions from the owner chat, owner actions from the tech chat
    assert lst.handle_update(_cb("h", f)) == "forbidden"
    assert lst.handle_update(_cb("d", f)) == "forbidden"
    for a in "rito":
        assert lst.handle_update(_cb(a, f, chat=TECH)) == "forbidden"
    # any other chat: nothing, not even an answer
    n = len(c.calls)
    for a in "ritohd":
        assert lst.handle_update(_cb(a, f, chat="1337")) == "unauthorized"
    assert len(c.calls) == n and c.sent() == []
    assert state.status_of(f.fingerprint) == "open" and _audit(state) == []
    # no tech configured: the tech chat is just another chat
    lst2 = _listener(state, tmp_path, c, tech="")
    assert lst2.handle_update(_cb("h", f, chat=TECH)) == "unauthorized"


def test_owner_can_be_own_tech(state, tmp_path):
    f = lookalike()
    state.record([f])
    c = FakeClient()
    lst = telegram.Listener(TOKEN, CHAT, state, tmp_path / "off", client=c, tech_chat_id=CHAT,
                            now=lambda: AT)
    assert lst.handle_update(_cb("t", f)) == "escalated"
    assert lst.handle_update(_cb("d", f)) == "tech-resolved"
    assert state.status_of(f.fingerprint) == "resolved"


def test_old_buttons_still_work_with_tech(state, tmp_path):
    f = lookalike()
    state.record([f])
    c = FakeClient()
    old = telegram.keyboard([f.fingerprint])          # one-row layout of earlier alerts
    out = _listener(state, tmp_path, c).handle_update(_cb("r", f, markup=old))
    assert out == "resolved" and state.status_of(f.fingerprint) == "resolved"
    rows = next(p for m, p in c.calls if m == "editMessageReplyMarkup")["reply_markup"]
    assert rows["inline_keyboard"][0][1]["callback_data"].startswith("v1:o:")


def test_open_marks_escalated(state, tmp_path):
    a, b = lookalike(), cert()
    state.record([a, b])
    state.set_status(b.fingerprint, "escalated", note="tech on it")
    text, fps = telegram.open_findings_text(state, tech_name="Marco")
    assert text.startswith("📋 <b>2 open findings</b>\n🆘 1 with Marco")
    assert "🆘 Marco is on it" in text and "🟨🟨⬜⬜⬜ <b>Probably fine, just FYI</b>" in text
    assert fps == [a.fingerprint, b.fingerprint]
    c = FakeClient()
    _listener(state, tmp_path, c).handle_update(
        {"update_id": 3, "message": {"text": "/open", "chat": {"id": int(CHAT)}}})
    kb = c.sent()[0]["reply_markup"]["inline_keyboard"]
    assert kb[0][0]["text"] == "🆘 Send to tech" and kb[2][0]["text"] == "🆘 Sent to Marco"


# --- config and setup ---------------------------------------------------------------
def test_config_tech_from_dotenv(tmp_path, monkeypatch):
    monkeypatch.delenv("TELEGRAM_TECH_CHAT_ID", raising=False)
    (tmp_path / "vigil.yaml").write_text(
        "domains: [acme.com]\nnotify:\n  tech_chat_id: ${TELEGRAM_TECH_CHAT_ID}\n")
    (tmp_path / ".env").write_text("TELEGRAM_TECH_CHAT_ID=-100777\n")
    n = cfgmod.load(tmp_path / "vigil.yaml").notify
    assert n.tech_chat_id == "-100777" and n.tech_name == "your tech" and n.org_contact_name == ""
    (tmp_path / ".env").write_text("")
    assert cfgmod.load(tmp_path / "vigil.yaml").notify.tech_chat_id == ""


def test_ensure_yaml_tech_keeps_owner_keys(tmp_path):
    p = tmp_path / "vigil.yaml"
    p.write_text("domains: [acme.com]\nnotify:\n  telegram_bot_token: ${TELEGRAM_BOT_TOKEN}\n"
                 "  telegram_chat_id: ${TELEGRAM_CHAT_ID}\n  tech_chat_id: '123'\n")
    assert ts.ensure_yaml(p, ts.TECH_KEYS) == "updated"
    raw = yaml.safe_load(p.read_text())["notify"]
    assert raw["tech_chat_id"] == "${TELEGRAM_TECH_CHAT_ID}"
    assert raw["telegram_chat_id"] == "${TELEGRAM_CHAT_ID}"
    assert ts.ensure_yaml(p, ts.TECH_KEYS) == "ok" and ts.ensure_yaml(p) == "ok"


def test_setup_tech(tmp_path, monkeypatch):
    c = FakeClient({
        "getMe": [ok({"id": 1, "username": "acme_vigil_bot"})],
        "getUpdates": [ok([{"update_id": 1, "message": {
            "text": "/start Code_12345ab", "chat": {"id": 777, "type": "private",
                                                    "first_name": "Marco"}}}])],
    })
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    monkeypatch.setattr(ts, "make_client", lambda: c)
    monkeypatch.setattr(ts, "new_code", lambda: "Code_12345ab")
    cfg = tmp_path / "vigil.yaml"
    cfg.write_text("organization: Acme\ndomains: [acme.com]\nnotify:\n"
                   "  telegram_bot_token: ${TELEGRAM_BOT_TOKEN}\n"
                   "  telegram_chat_id: ${TELEGRAM_CHAT_ID}\n")
    (tmp_path / ".env").write_text(f"TELEGRAM_BOT_TOKEN={TOKEN}\nTELEGRAM_CHAT_ID=4242\n")
    r = CliRunner().invoke(app, ["telegram-setup", "--tech", "--config", str(cfg)], input="y\n")
    assert r.exit_code == 0, r.output
    assert TOKEN not in r.output and "your tech" in r.output
    assert "https://t.me/acme_vigil_bot?start=Code_12345ab" in r.output
    env = cfgmod.read_dotenv(tmp_path / ".env")
    assert env == {"TELEGRAM_BOT_TOKEN": TOKEN, "TELEGRAM_CHAT_ID": "4242",
                   "TELEGRAM_TECH_CHAT_ID": "777"}
    n = cfgmod.load(cfg).notify
    assert n.tech_chat_id == "777" and n.telegram_chat_id == "4242"
    [test] = c.sent()
    assert test["chat_id"] == "777" and "connected as the tech for Acme" in test["text"]

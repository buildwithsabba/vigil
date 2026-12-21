"""Telegram alert layout (HTML cards) and `vigil telegram-setup` (all HTTP faked)."""

from __future__ import annotations

import re
import stat
from datetime import datetime, timezone

import httpx
import pytest
import yaml
from typer.testing import CliRunner

from vigil import config as cfgmod
from vigil import telegram
from vigil import telegram_setup as ts
from vigil.cli import app
from vigil.models import Finding, Severity
from vigil.state import State

CHAT = "424242"
TOKEN = "123456789:AAH-secret-token-value-0123456789abcd"
NOW = datetime(2026, 12, 21, tzinfo=timezone.utc)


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
        return httpx.Response(200, json={"ok": True, "result": [] if method == "getUpdates"
                                         else True})

    def close(self):
        pass

    def methods(self):
        return [m for m, _ in self.calls]


def ok(result):
    return httpx.Response(200, json={"ok": True, "result": result})


def lookalike():
    return Finding("ct-lookalike", "acme-login.com", Severity.HIGH,
                   "Lookalike certificate: acme-login.com", "acme.com",
                   "detail", "https://crt.sh/?q=acme-login.com")


def kev():
    return Finding("kev-exposure", "CVE-2024-21762:fortinet:fortios", Severity.CRITICAL,
                   "CVE-2024-21762 exploited in the wild: Fortinet FortiOS", "fortinet:fortios",
                   "detail", "https://nvd.nist.gov/vuln/detail/CVE-2024-21762")


def cert():
    return Finding("ct-lookalike", "cert:abc:www.acme.com", Severity.LOW,
                   "New certificate for www.acme.com", "www.acme.com", "detail", "")


# --- alert layout ------------------------------------------------------------------
def test_alert_layout():
    text, fps = telegram.format_alert([cert(), lookalike(), kev()], org="Acme", now=NOW)
    first = text.splitlines()[0]
    assert first == "🔴 <b>Vigil · 3 new signals</b>"
    assert "🏢 Acme" in text
    assert "<b>Lookalike domain got a certificate</b>" in text
    assert "<code>acme-login.com</code>" in text
    assert "<code>CVE-2024-21762 · Fortinet FortiOS</code>" in text
    assert "<b>New certificate for your domain</b>" in text
    assert text.count("Why it matters:") == 3 and text.count("What to do:") == 3
    assert text.rstrip().endswith("📅 2026-12-21 · Reply /open to see open findings")
    # most severe first, and buttons follow the same order as the cards
    assert fps == [kev().fingerprint, lookalike().fingerprint, cert().fingerprint]
    assert text.index("CVE-2024-21762") < text.index("acme-login.com")


def test_header_dot_is_highest_severity():
    low = Finding("discovery", "a.acme.com", Severity.LOW, "t", "a.acme.com")
    med = Finding("ct-lookalike", "acme-shop.com", Severity.MEDIUM, "t", "acme.com")
    assert telegram.format_alert([low])[0].startswith("🟡 <b>Vigil · 1 new signal</b>")
    assert telegram.format_alert([low, med])[0].startswith("🟠")
    info = Finding("x", "k", Severity.INFO, "t", "a")
    assert telegram.format_alert([info])[0].startswith("⚪")


def test_default_org_is_not_shown():
    assert "🏢" not in telegram.format_alert([lookalike()], org="my-org")[0]


def test_html_is_escaped():
    evil = Finding("weird-source", "k<b>", Severity.HIGH, "<script>alert(1)</script> & co",
                   "a<i>b", "Bad <a href='x'>link</a>. More.",
                   'https://example.com/?a=1&b="x"')
    text, _ = telegram.format_alert([evil], org="<Org & Co>")
    assert "<script>" not in text and "&lt;script&gt;" in text
    assert "&lt;Org &amp; Co&gt;" in text
    assert "<code>a&lt;i&gt;b</code>" in text
    assert "&lt;a href=" in text
    assert 'href="https://example.com/?a=1&amp;b=&quot;x&quot;"' in text
    # Only the tags we put there remain.
    assert set(re.findall(r"</?([a-z]+)", text)) <= {"b", "i", "code", "a"}


def test_non_http_urls_are_not_linked():
    f = Finding("x", "k", Severity.HIGH, "t", "a", "d", "javascript:alert(1)")
    assert "href" not in telegram.format_alert([f])[0]


def test_length_limit_and_more_line():
    big = [Finding("x", f"k{i}", Severity.HIGH, "T" * 500 + str(i), "a" * 400,
                   ("word " * 400) + ".", "https://example.com/" + "p" * 400)
           for i in range(20)]
    text, fps = telegram.format_alert(big, now=NOW)
    assert telegram._tg_len(text) <= telegram.MAX_LEN
    assert len(fps) <= telegram.MAX_BUTTONS
    m = re.search(r"\+(\d+) more", text)
    assert m and int(m.group(1)) == 20 - len(fps)
    assert text.count("Why it matters:") == len(fps)
    assert "Reply /open" in text


def test_more_line_when_over_button_cap():
    fs = [Finding("discovery", f"h{i}.acme.com", Severity.LOW, "t", f"h{i}.acme.com")
          for i in range(10)]
    text, fps = telegram.format_alert(fs)
    assert len(fps) == 8 and "+2 more" in text and "vigil findings" in text


def test_send_alert_uses_html_and_same_buttons():
    fs = [lookalike(), kev()]
    c = FakeClient()
    telegram.send_alert(TOKEN, CHAT, "# markdown report", fs, client=c, org="Acme")
    method, payload = c.calls[0]
    assert method == "sendMessage" and payload["parse_mode"] == "HTML"
    assert "markdown report" not in payload["text"]
    rows = payload["reply_markup"]["inline_keyboard"]
    k = kev().fingerprint
    assert rows[0] == [
        {"text": f"✅ Resolved {k[:8]}", "callback_data": f"v1:r:{k[:12]}"},
        {"text": f"🙈 Not relevant {k[:8]}", "callback_data": f"v1:i:{k[:12]}"}]
    assert all(telegram.parse_callback(b["callback_data"]) for r in rows for b in r)


def test_send_alert_without_findings_is_plain_text():
    c = FakeClient()
    telegram.send_alert(TOKEN, CHAT, "<plain>", [], client=c)
    payload = c.calls[0][1]
    assert payload["text"] == "<plain>" and "parse_mode" not in payload


def test_no_findings_sends_nothing(monkeypatch):
    import vigil.notify as notify
    from vigil.config import NotifyConfig

    sent = []
    monkeypatch.setattr(notify, "send_alert", lambda *a, **k: sent.append(a))
    notify.deliver("Nothing new", NotifyConfig(telegram_bot_token=TOKEN, telegram_chat_id=CHAT),
                   has_news=False, findings=[])
    assert sent == []


def test_open_reply_is_html(tmp_path):
    state = State(tmp_path / ".vigil")
    state.record([lookalike(), kev(), Finding("x", "<k>", Severity.LOW, "<evil>", "a&b")])
    text, fps = telegram.open_findings_text(state)
    assert text.startswith("📋 <b>3 open findings</b>")
    assert "<b>Lookalike domain got a certificate</b>" in text
    assert "&lt;evil&gt;" in text and "<evil>" not in text
    assert len(fps) == 3 and telegram._tg_len(text) <= telegram.MAX_LEN
    many = State(tmp_path / ".v2")
    many.record([Finding("x", f"k{i}", Severity.HIGH, "T" * 300, "a" * 200) for i in range(30)])
    text, fps = telegram.open_findings_text(many)
    assert telegram._tg_len(text) <= telegram.MAX_LEN and "more" in text
    assert len(fps) <= telegram.MAX_BUTTONS
    assert telegram.open_findings_text(State(tmp_path / ".v3"))[0].startswith("✅")


def test_listener_open_sends_html(tmp_path):
    state = State(tmp_path / ".vigil")
    state.record([lookalike()])
    c = FakeClient()
    lst = telegram.Listener(TOKEN, CHAT, state, tmp_path / "off", client=c)
    lst.handle_update({"update_id": 1, "message": {"text": "/open", "chat": {"id": int(CHAT)}}})
    assert c.calls[0][1]["parse_mode"] == "HTML"


# --- setup: pieces ----------------------------------------------------------------------
def test_token_format_and_get_me():
    with pytest.raises(ts.SetupError):
        ts.get_me(FakeClient(), "not-a-token")
    c = FakeClient({"getMe": [ok({"id": 1, "username": "acme_vigil_bot"})]})
    assert ts.get_me(c, TOKEN)["username"] == "acme_vigil_bot"
    bad = FakeClient({"getMe": [httpx.Response(401, json={"ok": False,
                                                          "description": f"no {TOKEN}"})]})
    with pytest.raises(ts.SetupError) as ei:
        ts.get_me(bad, TOKEN)
    assert "rejected" in str(ei.value) and TOKEN not in str(ei.value)
    down = FakeClient({"getMe": [httpx.ConnectError("boom")]})
    with pytest.raises(ts.SetupError) as ei:
        ts.get_me(down, TOKEN)
    assert "reach Telegram" in str(ei.value) and TOKEN not in str(ei.value)


def test_code_and_links():
    code = ts.new_code()
    assert re.fullmatch(r"[A-Za-z0-9_-]{12}", code) and code != ts.new_code()
    assert ts.deep_links("acme_bot", code) == (f"https://t.me/acme_bot?start={code}",
                                               f"https://t.me/acme_bot?startgroup={code}")
    assert ts.is_start_with_code(f"/start {code}", code, "acme_bot")
    assert ts.is_start_with_code(f"/start@Acme_Bot {code}", code, "acme_bot")
    for bad in ("/start", f"/start {code}x", f"/start@other_bot {code}", f"hi {code}",
                f"/start {code} extra", None):
        assert not ts.is_start_with_code(bad, code, "acme_bot"), bad


def _msg(uid, chat_id, text, kind="private", **chat):
    return {"update_id": uid, "message": {"text": text, "chat": {"id": chat_id, "type": kind,
                                                                 **chat}}}


def test_wait_binds_only_the_chat_with_the_code():
    code = "abcDEF123_-x"
    c = FakeClient({"getUpdates": [
        ok([_msg(10, 666, "/start"), _msg(11, 777, "/start wrongcode")]),
        ok([_msg(12, -100123, f"/start@acme_bot {code}", "supergroup", title="Office")]),
    ]})
    chats = ts.wait_for_chats(c, TOKEN, "acme_bot", code, wait=60)
    assert [ch["id"] for ch in chats] == [-100123]
    # the read updates are acknowledged
    assert c.calls[-1] == ("getUpdates", {"offset": 13, "timeout": 0})


def test_wait_times_out():
    t = iter([0, 0, 30, 61, 61])
    c = FakeClient()
    assert ts.wait_for_chats(c, TOKEN, "acme_bot", "code", wait=60,
                             clock=lambda: next(t)) == []


def test_wait_any_chat_collects_all():
    c = FakeClient({"getUpdates": [ok([
        _msg(1, 5, "hi", first_name="Ann"),
        {"update_id": 2, "my_chat_member": {"chat": {"id": -9, "type": "group", "title": "Ops"}}},
        _msg(3, 5, "again", first_name="Ann"),
    ])]})
    chats = ts.wait_for_chats(c, TOKEN, "acme_bot", None, wait=60)
    assert sorted(ch["id"] for ch in chats) == [-9, 5]
    assert ts.describe_chat(chats[0]) == "Ann (private, id 5)"


def test_wait_conflict_has_hint():
    c = FakeClient({"getUpdates": [httpx.Response(409, json={"ok": False,
                                                             "description": "Conflict"})]})
    with pytest.raises(ts.SetupError) as ei:
        ts.wait_for_chats(c, TOKEN, "acme_bot", "code", wait=60)
    assert "webhook" in str(ei.value)


def test_write_env_updates_and_is_private(tmp_path):
    env = tmp_path / ".env"
    env.write_text("# keep me\nHIBP_API_KEY=abc\nTELEGRAM_BOT_TOKEN=old\nTELEGRAM_BOT_TOKEN=dup\n")
    ts.write_env(env, {"TELEGRAM_BOT_TOKEN": TOKEN, "TELEGRAM_CHAT_ID": "-100"})
    lines = env.read_text().splitlines()
    assert lines == ["# keep me", "HIBP_API_KEY=abc", f"TELEGRAM_BOT_TOKEN={TOKEN}",
                     "TELEGRAM_CHAT_ID=-100"]
    assert stat.S_IMODE(env.stat().st_mode) == 0o600
    new = tmp_path / "sub" / ".env"
    ts.write_env(new, {"A": "1"})
    assert new.read_text() == "A=1\n" and stat.S_IMODE(new.stat().st_mode) == 0o600


def test_ensure_yaml(tmp_path):
    p = tmp_path / "vigil.yaml"
    assert ts.ensure_yaml(p) == "missing"
    p.write_text("domains: [acme.com]\nnotify:\n  # comment\n  report_dir: reports\n"
                 "  telegram_bot_token: 123:literal\n")
    assert ts.ensure_yaml(p) == "updated"
    raw = yaml.safe_load(p.read_text())
    assert raw["notify"]["telegram_bot_token"] == "${TELEGRAM_BOT_TOKEN}"
    assert raw["notify"]["telegram_chat_id"] == "${TELEGRAM_CHAT_ID}"
    assert raw["notify"]["report_dir"] == "reports" and "# comment" in p.read_text()
    assert "literal" not in p.read_text()
    assert ts.ensure_yaml(p) == "ok"
    q = tmp_path / "b.yaml"
    q.write_text("domains: [acme.com]\n")
    assert ts.ensure_yaml(q) == "updated"
    assert yaml.safe_load(q.read_text())["notify"]["telegram_chat_id"] == "${TELEGRAM_CHAT_ID}"
    r = tmp_path / "c.yaml"
    r.write_text("domains: [acme.com]\nnotify: {}\n")
    assert ts.ensure_yaml(r) == "manual" and r.read_text().endswith("notify: {}\n")


def test_config_reads_dotenv_next_to_it(tmp_path, monkeypatch):
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    monkeypatch.delenv("TELEGRAM_CHAT_ID", raising=False)
    (tmp_path / "vigil.yaml").write_text(
        "domains: [acme.com]\nnotify:\n  telegram_bot_token: ${TELEGRAM_BOT_TOKEN}\n"
        "  telegram_chat_id: ${TELEGRAM_CHAT_ID}\n")
    (tmp_path / ".env").write_text(f"TELEGRAM_BOT_TOKEN='{TOKEN}'\nexport TELEGRAM_CHAT_ID=-5\n")
    c = cfgmod.load(tmp_path / "vigil.yaml")
    assert c.notify.telegram_bot_token == TOKEN and c.notify.telegram_chat_id == "-5"
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "77")      # the environment wins
    assert cfgmod.load(tmp_path / "vigil.yaml").notify.telegram_chat_id == "77"


# --- setup: the command ------------------------------------------------------------------
def _run_setup(tmp_path, monkeypatch, client, args=(), input=None):
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    monkeypatch.setattr(ts, "make_client", lambda: client)
    monkeypatch.setattr(ts, "new_code", lambda: "Code_12345ab")
    cfg = tmp_path / "vigil.yaml"
    if not cfg.exists():
        cfg.write_text("organization: Acme\ndomains: [acme.com]\n")
    return CliRunner().invoke(app, ["telegram-setup", "--config", str(cfg), *args],
                              input=input)


def test_setup_command_end_to_end(tmp_path, monkeypatch):
    c = FakeClient({
        "getMe": [ok({"id": 1, "username": "acme_vigil_bot"})],
        "getUpdates": [ok([_msg(1, 666, "/start"),
                           _msg(2, 4242, "/start Code_12345ab", first_name="Ann")])],
    })
    r = _run_setup(tmp_path, monkeypatch, c, input=TOKEN + "\n")
    assert r.exit_code == 0, r.output
    assert TOKEN not in r.output
    assert "@acme_vigil_bot" in r.output
    assert "https://t.me/acme_vigil_bot?start=Code_12345ab" in r.output
    assert "https://t.me/acme_vigil_bot?startgroup=Code_12345ab" in r.output
    env = cfgmod.read_dotenv(tmp_path / ".env")
    assert env == {"TELEGRAM_BOT_TOKEN": TOKEN, "TELEGRAM_CHAT_ID": "4242"}
    cfg = cfgmod.load(tmp_path / "vigil.yaml")
    assert cfg.notify.telegram_chat_id == "4242"
    sends = [p for m, p in c.calls if m == "sendMessage"]
    assert len(sends) == 1 and sends[0]["chat_id"] == "4242"
    assert "Vigil is connected" in sends[0]["text"] and "Acme" in sends[0]["text"]


def test_setup_no_test_and_env_file(tmp_path, monkeypatch):
    c = FakeClient({
        "getMe": [ok({"id": 1, "username": "acme_vigil_bot"})],
        "getUpdates": [ok([_msg(1, 4242, "/start Code_12345ab")])],
    })
    envf = tmp_path / "secrets" / "tg.env"
    r = _run_setup(tmp_path, monkeypatch, c, ["--no-test", "--env-file", str(envf)],
                   input=TOKEN + "\n")
    assert r.exit_code == 0, r.output
    assert "sendMessage" not in c.methods()
    assert cfgmod.read_dotenv(envf)["TELEGRAM_CHAT_ID"] == "4242"


def test_setup_token_from_env(tmp_path, monkeypatch):
    c = FakeClient({"getMe": [ok({"id": 1, "username": "b_bot"})],
                    "getUpdates": [ok([_msg(1, 9, "/start Code_12345ab")])]})
    monkeypatch.setattr(ts, "make_client", lambda: c)
    monkeypatch.setattr(ts, "new_code", lambda: "Code_12345ab")
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", TOKEN)
    (tmp_path / "vigil.yaml").write_text("domains: [acme.com]\n")
    r = CliRunner().invoke(app, ["telegram-setup", "-c", str(tmp_path / "vigil.yaml"),
                                 "--no-test"])
    assert r.exit_code == 0, r.output
    assert TOKEN not in r.output
    assert "$TELEGRAM_BOT_TOKEN" in r.output


def test_setup_bad_token(tmp_path, monkeypatch):
    c = FakeClient({"getMe": [httpx.Response(401, json={"ok": False,
                                                        "description": "Unauthorized"})]})
    r = _run_setup(tmp_path, monkeypatch, c, input=TOKEN + "\n")
    assert r.exit_code == 1 and "rejected" in r.output and TOKEN not in r.output
    assert not (tmp_path / ".env").exists()


def test_setup_no_message(tmp_path, monkeypatch):
    c = FakeClient({"getMe": [ok({"id": 1, "username": "b_bot"})]})
    r = _run_setup(tmp_path, monkeypatch, c, ["--wait", "1"], input=TOKEN + "\n")
    assert r.exit_code == 1 and "No message reached the bot" in r.output
    assert not (tmp_path / ".env").exists()


def test_setup_any_chat_lets_you_choose(tmp_path, monkeypatch):
    c = FakeClient({
        "getMe": [ok({"id": 1, "username": "b_bot"})],
        "getUpdates": [ok([_msg(1, 5, "hi", first_name="Ann"),
                           _msg(2, -9, "hello", "group", title="Office")])],
    })
    r = _run_setup(tmp_path, monkeypatch, c, ["--any-chat", "--no-test"],
                   input=TOKEN + "\n2\n")
    assert r.exit_code == 0, r.output
    assert "Office (group, id -9)" in r.output
    assert cfgmod.read_dotenv(tmp_path / ".env")["TELEGRAM_CHAT_ID"] == "-9"

"""Signs of life: heartbeat, failing checks, gaps, alerts kept when a channel is down."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx
import pytest
from typer.testing import CliRunner

import vigil.cli as vcli
import vigil.notify as notify
from vigil import config as cfgmod
from vigil import health
from vigil.config import Config, HeartbeatConfig, NotifyConfig
from vigil.models import Finding, Severity
from vigil.runner import RunResult
from vigil.state import State

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
OK = {"ct-lookalike"}


class Clock:
    """Moves the audit log's clock together with the `now` given to after_run."""

    def __init__(self, monkeypatch):
        self.now = T0
        monkeypatch.setattr("vigil.state._now", lambda: self.now.isoformat(timespec="seconds"))


@pytest.fixture
def env(tmp_path, monkeypatch):
    sent, down = [], []

    def fake(token, chat, text, findings=None, **k):
        if down:
            raise httpx.ConnectError("offline")
        sent.append((text, findings))

    monkeypatch.setattr(notify, "send_alert", fake)
    c = Config("Acme", ["acme.com"], state_dir=tmp_path / "st",
               notify=NotifyConfig(telegram_bot_token="1:a", telegram_chat_id="4"))
    e = type("Env", (), {})()
    e.c, e.s, e.sent, e.down, e.clock = c, State(c.state_dir), sent, down, Clock(monkeypatch)

    def run(hours=24, checked=OK, problems=None, **k):
        e.clock.now += timedelta(hours=hours)
        return health.after_run(c, e.s, checked=set(checked), problems=problems or {},
                                now=e.clock.now, **k)
    e.run = run
    return e


def finding(key="a"):
    return Finding(source="ct-lookalike", key=key, severity=Severity.HIGH, title=f"T {key}",
                   asset="acme.com")


def test_first_run_then_weekly_and_quiet_in_between(env):
    assert "First check done" in env.run()[0]
    assert [env.run() for _ in range(6)] == [[]] * 6
    (msg,) = env.run()
    assert msg.startswith("🟢 Vigil is working · Acme") and "7 checks" in msg
    assert len(env.sent) == 2


def test_heartbeat_can_be_turned_off(env):
    env.c.heartbeat.every_days = 0
    assert [env.run() for _ in range(9)] == [[]] * 9 and env.sent == []


def test_failing_check_is_reported_once_after_two_runs_then_recovery(env):
    env.run()
    bad = {"kev-exposure": "HTTPError: https://x.test/a?key=SECRET down"}
    assert env.run(problems=bad) == []
    (msg,) = env.run(problems=bad)
    assert "kev-exposure" in msg and "SECRET" not in msg
    assert env.run(problems=bad) == []
    # not run at all is not a recovery
    assert env.run() == []
    assert env.run(checked=OK | {"kev-exposure"}) == ["✅ Working again: kev-exposure"]


def test_weekly_message_is_not_green_when_something_fails(env):
    env.run()
    for _ in range(6):
        env.run(problems={"kev-exposure": "down"})
    assert env.run(problems={"kev-exposure": "down"})[-1].startswith("🟠")
    env.c.heartbeat.every_days = 1
    assert env.run(checked=(), problems={"domain acme.com": "no proof"})[-1].startswith("🔴")


def test_gap_is_reported(env):
    env.run()
    assert env.run(hours=30) == []
    (msg,) = env.run(hours=72)
    assert "Nothing was checked between" in msg


def test_interval_of_the_loop_is_respected(env):
    env.run(every=72)
    assert env.run(hours=72, every=72) == []


def test_notice_waits_for_the_network(env):
    env.down.append(1)
    env.run()
    assert env.sent == []
    env.down.clear()
    assert env.run() == []
    assert "First check done" in env.sent[0][0]
    env.run()
    assert len(env.sent) == 1


def test_alert_is_not_lost_when_the_channel_is_down(env, capsys):
    new = env.s.record([finding("a"), finding("b")])
    env.down.append(1)
    assert notify.deliver("# r", env.c.notify, True, new, state=env.s) == ["stdout"]
    assert notify.resend(env.c.notify, env.s) == []
    assert "try again" in capsys.readouterr().err
    env.s.set_status(new[1].fingerprint, "resolved")      # handled meanwhile: no need to alert
    env.down.clear()
    assert notify.resend(env.c.notify, env.s) == ["telegram"]
    assert [f.key for f in env.sent[0][1]] == ["a"]
    assert notify.resend(env.c.notify, env.s) == [] and len(env.sent) == 1


def test_one_channel_down_does_not_stop_the_other(env, monkeypatch):
    env.c.notify.smtp_host, env.c.notify.email_from, env.c.notify.email_to = "h", "a@x.it", "b@x.it"
    mails = []
    monkeypatch.setattr(notify, "_send_email", lambda text, cfg: mails.append(text))
    env.down.append(1)
    new = env.s.record([finding()])
    assert notify.push("# r", env.c.notify, new, state=env.s) == ["email"]
    env.down.clear()
    assert notify.resend(env.c.notify, env.s) == ["telegram"] and len(mails) == 1


def test_overdue_from_the_listener(env):
    env.run()
    t = env.clock.now.timestamp()
    clock = [t]
    od = health.Overdue(env.c, env.s, clock=lambda: clock[0])

    def polls(hours):
        said = []
        for _ in range(int(hours * 60)):
            clock[0] += 60
            said.append(od())
        return sum(said)

    assert polls(35) == 0
    assert polls(3) == 1 and "stopped checking" in env.sent[-1][0]
    assert polls(24) == 0
    assert health.Overdue(env.c, env.s, clock=lambda: clock[0])() is False


def test_overdue_waits_after_the_machine_slept(env):
    env.run()
    clock = [env.clock.now.timestamp()]
    od = health.Overdue(env.c, env.s, clock=lambda: clock[0])
    od()
    clock[0] += 60 * 3600                  # asleep; the scheduler is about to catch up
    n = len(env.sent)
    assert not any([od(), od()]) and len(env.sent) == n


def test_ping_only_when_something_was_checked(env, monkeypatch):
    urls = []
    monkeypatch.setattr(health, "ping", urls.append)
    env.c.heartbeat.ping_url = "https://hc.test/x"
    env.run(checked=(), problems={"watch": "boom"})
    assert urls == []
    env.run()
    assert urls == ["https://hc.test/x"]


CFG = """\
organization: Acme
domains: [acme.com]
notify: {telegram_bot_token: "1:a", telegram_chat_id: "4"}
"""


def test_a_crash_in_watch_is_reported(env, tmp_path, monkeypatch):
    p = tmp_path / "vigil.yaml"
    p.write_text(CFG)
    monkeypatch.setenv("VIGIL_STATE_DIR", str(tmp_path / "w"))

    def boom(c, s):
        raise RuntimeError("disk full")

    monkeypatch.setattr(vcli, "run", boom)
    r = CliRunner().invoke(vcli.app, ["watch", "-c", str(p)])
    assert r.exit_code == 1
    assert "watch: RuntimeError: disk full" in env.sent[0][0]


def test_watch_reports_an_unverified_domain(env, tmp_path, monkeypatch):
    p = tmp_path / "vigil.yaml"
    p.write_text(CFG)
    monkeypatch.setenv("VIGIL_STATE_DIR", str(tmp_path / "w"))
    monkeypatch.setattr(vcli, "run", lambda c, s: RunResult(domains=[]))
    for _ in range(2):
        assert CliRunner().invoke(vcli.app, ["watch", "-c", str(p)]).exit_code == 2
    assert env.sent[0][0].startswith("🔴")
    assert "domain acme.com: ownership proof not found" in env.sent[1][0]


def test_config(tmp_path):
    p = tmp_path / "vigil.yaml"
    p.write_text(CFG)
    assert cfgmod.load(p).heartbeat == HeartbeatConfig(7, 24, "")
    p.write_text(CFG + "heartbeat: {every_days: 0, expect_hours: 168, ping_url: '${PING}'}\n")
    (tmp_path / ".env").write_text("PING=https://hc.test/x\n")
    assert cfgmod.load(p).heartbeat == HeartbeatConfig(0, 168, "https://hc.test/x")
    p.write_text(CFG + "heartbeat: {ping_url: 'http://hc.test/x'}\n")
    with pytest.raises(ValueError, match="https"):
        cfgmod.load(p)

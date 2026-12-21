"""Tests for the deception sink: classify -> finding -> blocklist -> alert, and
that it is safe to call from many honeypot threads at once."""

from __future__ import annotations

import threading

import pytest

import vigil.sensor.sink as sink_mod
from vigil.config import Config, NotifyConfig
from vigil.sensor.events import HitEvent
from vigil.sensor.sink import SensorSink
from vigil.state import State


def _sink(tmp_path, threadsafe=False, alerts=None):
    st = State(tmp_path, threadsafe=threadsafe)
    cfg = Config(organization="t", domains=["example.com"],
                 state_dir=tmp_path, notify=NotifyConfig())
    s = SensorSink(st, cfg, tmp_path)
    return s, st


def test_suspicious_hit_records_finding_and_blocklist(tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr(sink_mod, "deliver", lambda text, cfg, has_news, **k: sent.append(text))
    s, st = _sink(tmp_path)
    s(HitEvent.now(ip="9.9.9.9", method="GET", path="/.env", user_agent="sqlmap/1.7"))
    rows = list(st.db.execute("select source, severity, asset from findings"))
    assert len(rows) == 1 and rows[0]["source"] == "deception" and rows[0]["asset"] == "9.9.9.9"
    assert (tmp_path / "blocklist.txt").read_text().split() == ["9.9.9.9"]
    assert sent and "9.9.9.9" in sent[0]          # alert fired on the new offender


def test_same_ip_same_day_deduped(tmp_path, monkeypatch):
    alerts = []
    monkeypatch.setattr(sink_mod, "deliver", lambda *a, **k: alerts.append(1))
    s, st = _sink(tmp_path)
    for path in ("/.env", "/admin", "/wp-login.php"):
        s(HitEvent.now(ip="1.1.1.1", method="GET", path=path))
    assert list(st.db.execute("select count(*) c from findings"))[0]["c"] == 1
    assert (tmp_path / "blocklist.txt").read_text().split() == ["1.1.1.1"]  # no dupes
    assert len(alerts) == 1                        # alert only on first sighting


def test_canary_hit_is_tagged_and_critical(tmp_path, monkeypatch):
    monkeypatch.setattr(sink_mod, "deliver", lambda *a, **k: None)
    s, st = _sink(tmp_path)
    rec = s.canary.mint("fake-aws-key")
    s(HitEvent.now(ip="2.2.2.2", method="GET", path=rec["url_path"]))
    row = list(st.db.execute("select severity, title from findings"))[0]
    assert row["severity"] == 4 and "canary" in row["title"].lower()


def test_concurrent_hits_are_thread_safe(tmp_path, monkeypatch):
    """Regression: the honeypot calls the sink from many threads; the shared
    SQLite connection must never be touched by two at once."""
    monkeypatch.setattr(sink_mod, "deliver", lambda *a, **k: None)
    s, st = _sink(tmp_path, threadsafe=True)
    errors = []

    def hammer(n):
        try:
            for i in range(20):
                s(HitEvent.now(ip=f"10.0.0.{n}", method="GET", path=f"/admin/{i}",
                               user_agent="nuclei"))
        except Exception as e:          # pragma: no cover - only on a real failure
            errors.append(e)

    threads = [threading.Thread(target=hammer, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors, errors
    # One finding per distinct IP (deduped per ip/day), 8 offenders staged.
    assert list(st.db.execute("select count(*) c from findings"))[0]["c"] == 8
    assert len((tmp_path / "blocklist.txt").read_text().split()) == 8

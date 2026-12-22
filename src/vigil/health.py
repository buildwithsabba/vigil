"""Signs of life: a silent Vigil must mean "nothing found", never "stopped working".

After every `vigil watch` run, `after_run` records the run in the audit log and queues short
notices: a periodic "still working" message, a check that keeps failing (and its recovery),
and a gap during which nothing was checked. `Overdue` does the last one while `watch` is not
running at all, from the `telegram-listen` process. When the whole machine is off nobody here
can speak: `heartbeat.ping_url` lets an outside monitor notice that.
"""

from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

import httpx

from . import notify
from .config import Config
from .state import State

FAILS_BEFORE_ALERT = 2      # one bad run is usually the network; two in a row is a problem
LATE = 1.5                  # a run is late after this many times the expected interval
OVERDUE_GRACE = 3600        # seconds awake before saying so: a laptop catches up after sleep
MAX_NOTICES = 10


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _when(ts: str | datetime) -> str:
    d = datetime.fromisoformat(ts) if isinstance(ts, str) else ts
    return d.astimezone().strftime("%d %b %H:%M")


def _short(err: str) -> str:
    err = re.sub(r"(https?://[^\s?'\"]+)\?[^\s'\"]*", r"\1", err)     # no query strings
    return " ".join(err.split())[:160]


def last_run(state: State) -> tuple[str, float] | None:
    """(timestamp, expected hours between runs) of the last completed `vigil watch` run."""
    row = state.db.execute(
        "SELECT ts, data FROM audit WHERE action='watch.run' ORDER BY id DESC LIMIT 1").fetchone()
    if not row:
        return None
    return row["ts"], float(json.loads(row["data"]).get("expect_hours") or 24)


def after_run(c: Config, state: State, *, checked: set[str], problems: dict[str, str],
              skipped: list[str] = (), every: int = 0, now: datetime | None = None) -> list[str]:
    """Record the run, then queue and send the notices it calls for. Returns the notices.

    `checked`: names of the checks that worked. `problems`: name -> error for those that did not.
    A check in neither did not run this time, so an earlier problem with it stays open.
    """
    now = now or _now()
    expect = every if every > 0 else c.heartbeat.expect_hours
    prev = last_run(state)
    state.audit("watch.run", c.organization, {
        "checked": sorted(checked), "problems": sorted(problems), "expect_hours": expect})
    out: list[str] = []

    if prev and now - datetime.fromisoformat(prev[0]) > timedelta(hours=LATE * expect):
        out.append(f"⚠️ Vigil is checking again. Nothing was checked between {_when(prev[0])} "
                   f"and {_when(now)}: it was off, or the computer it runs on was.")

    known = state.get_meta("problems", {})
    failing, back = [], []
    for name, err in problems.items():
        p = known.setdefault(name, {"count": 0, "since": now.isoformat(), "alerted": False})
        p["count"] += 1
        p["error"] = _short(err)
        if not p["alerted"] and (p["count"] >= FAILS_BEFORE_ALERT or name == "watch"):
            p["alerted"] = True
            failing.append(f"- {name}: {p['error']}")
    for name in [n for n in known if n not in problems and (n in checked or n == "watch")]:
        if known.pop(name)["alerted"]:
            back.append(name)
    state.set_meta("problems", known)
    if failing:
        out.append("⚠️ Vigil is not checking everything\nThese checks keep failing, so silence "
                   "about them does not mean all is well:\n" + "\n".join(failing))
    if back:
        out.append("✅ Working again: " + ", ".join(sorted(back)))

    days = c.heartbeat.every_days
    last = state.get_meta("heartbeat_at")
    # Two hours of slack, so a daily run a few minutes early does not slip to the next day.
    if days and (not last or now - datetime.fromisoformat(last)
                 >= timedelta(days=days) - timedelta(hours=2)):
        out.append(_report(c, state, checked, known, skipped, last))
        state.set_meta("heartbeat_at", now.isoformat())
        state.set_meta("heartbeat_audit",
                       state.db.execute("SELECT MAX(id) FROM audit").fetchone()[0])

    send_notices(c, state, out)
    if checked and c.heartbeat.ping_url:
        ping(c.heartbeat.ping_url)
    return out


def _report(c: Config, state: State, checked: set[str], problems: dict, skipped, last) -> str:
    since = last or ""
    runs = state.db.execute("SELECT COUNT(*) FROM audit WHERE action='watch.run' AND id>?",
                            (state.get_meta("heartbeat_audit", 0),)).fetchone()[0]
    new = state.db.execute("SELECT COUNT(*) FROM findings WHERE first_seen>=?",
                           (since,)).fetchone()[0]
    still = len(state.list_findings(("open", "escalated")))
    if not checked:
        head = "🔴 Vigil is running but checking nothing"
    elif problems:
        head = "🟠 Vigil is working, but not everything is checked"
    else:
        head = "🟢 Vigil is working"
    lines = [f"{head} · {c.organization}"]
    if last:
        lines.append(f"Since {_when(last)}: {runs} check{'s' if runs != 1 else ''}, "
                     f"{new} new finding{'s' if new != 1 else ''}.")
    else:
        lines.append("First check done. You will hear from Vigil when it finds something, when a "
                     f"check stops working, and every {c.heartbeat.every_days} days like this.")
    lines.append(f"Still open: {still}" + (" (/open lists them)." if still else "."))
    if checked:
        lines.append("Checked: " + ", ".join(sorted(checked)) + ".")
    if problems:
        lines.append("Failing: " + ", ".join(sorted(problems)) + ".")
    if skipped:
        lines.append("Not set up: " + ", ".join(skipped) + ".")
    return "\n".join(lines)


def send_notices(c: Config, state: State, notices: list[str]) -> None:
    """Send now, or keep for the next run when no channel can be reached."""
    if not notify.channels(c.notify):
        return
    queue = (state.get_meta("notices", []) + list(notices))[-MAX_NOTICES:]
    if queue and notify.push("\n\n".join(queue), c.notify, state=state):
        queue = []
    state.set_meta("notices", queue)


def ping(url: str) -> bool:
    """Tell an outside monitor (a "dead man's switch") that a run finished. Sends no data."""
    try:
        return httpx.get(url, timeout=10).is_success
    except httpx.HTTPError:
        return False


class Overdue:
    """Called on every Telegram poll: says so once when `vigil watch` has stopped running."""

    def __init__(self, c: Config, state: State, clock=time.time):
        self.c, self.state, self.clock = c, state, clock
        self.seen: float | None = None      # when this process first saw the run was late
        self.polled: float | None = None

    def __call__(self) -> bool:
        now, before = self.clock(), self.polled
        self.polled = now
        if before is not None and now - before > 900:
            self.seen = None                # the machine slept: give the scheduler time
        run = last_run(self.state)
        if not run or now - datetime.fromisoformat(run[0]).timestamp() <= LATE * run[1] * 3600:
            self.seen = None
            return False
        if self.seen is None:
            self.seen = now
        if now - self.seen < OVERDUE_GRACE or self.state.get_meta("overdue_for") == run[0]:
            return False
        self.state.set_meta("overdue_for", run[0])
        send_notices(self.c, self.state, [
            f"🔴 Vigil has stopped checking\nThe last check was on {_when(run[0])}. "
            "Until `vigil watch` runs again, silence does not mean all is well."])
        return True

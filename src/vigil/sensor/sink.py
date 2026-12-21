"""Wire decoy hits into Vigil: classify, record a finding, alert, stage a blocklist.

The honeypot calls a SensorSink for every hit. The sink keeps a short per-IP
history (in memory), asks the detector for a verdict, and when a hit is
suspicious records ONE finding per offender IP per day (so a noisy scanner does
not flood the report). The first time an offender appears it fires the normal
notify channels and appends the IP to a blocklist file.

Response is staged, never automatic: the blocklist is a file for a human to
review and apply at their firewall/CDN. Vigil never blocks or strikes back.
"""

from __future__ import annotations

import threading
from collections import OrderedDict, deque
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from ..config import Config
from ..models import Finding, Severity
from ..notify import deliver
from ..state import State, short_fp
from .canary import CanaryStore
from .detect import classify
from .events import HitEvent

HISTORY_PER_IP = 200
MAX_TRACKED_IPS = 5000


class SensorSink:
    def __init__(self, state: State, config: Config, state_dir: Path):
        self.state = state
        self.config = config
        self.blocklist_path = state_dir / "blocklist.txt"
        self.canary = CanaryStore(state_dir / "canaries.json")
        self._history: "OrderedDict[str, deque[HitEvent]]" = OrderedDict()
        # The honeypot is multi-threaded; serialise all state/history work here
        # so the shared SQLite connection is only ever touched by one thread.
        self._lock = threading.Lock()

    def __call__(self, event: HitEvent) -> None:
        with self._lock:
            self._handle(event)

    def _handle(self, event: HitEvent) -> None:
        # Tag the hit as a canary trigger if its path or body carries a known token.
        cid = self.canary.match(event.path) or self.canary.match(event.body_preview)
        if cid:
            event = replace(event, kind="canary", canary_id=cid)

        hist = list(self._history.get(event.ip, ()))
        verdict = classify(event, hist)
        self._remember(event)

        if not verdict.suspicious:
            return
        finding = self._finding(event, verdict)
        new = self.state.record([finding])
        self.state.audit("sensor.hit", event.ip,
                         {"path": event.path, "labels": verdict.labels,
                          "confidence": round(verdict.confidence, 2), "kind": event.kind})
        if new:                      # first suspicious finding for this IP today
            self._add_offender(event.ip)
            self._alert(new[0])

    # -- helpers ----------------------------------------------------------
    def _remember(self, event: HitEvent) -> None:
        dq = self._history.get(event.ip)
        if dq is None:
            dq = deque(maxlen=HISTORY_PER_IP)
            self._history[event.ip] = dq
        dq.append(event)
        self._history.move_to_end(event.ip)
        while len(self._history) > MAX_TRACKED_IPS:
            self._history.popitem(last=False)

    def _finding(self, event: HitEvent, verdict) -> Finding:
        day = datetime.now(timezone.utc).date().isoformat()
        sev = Severity[verdict.severity_name()]
        # verdict.reason already names the decoy, the source IP and any tool seen,
        # so the detail only adds what it doesn't say.
        detail = (
            f"{verdict.reason} "
            f"User-agent: {event.user_agent or 'none'}. "
            f"Signals: {', '.join(verdict.labels) or 'n/a'} "
            f"(confidence {verdict.confidence:.0%}). "
            "Nothing legitimate reaches these decoys, so this is reconnaissance or an "
            "attack in progress. If the source is hostile, add it to your firewall or CDN "
            "blocklist (staged in `vigil sensor blocklist`). Vigil never blocks on its own."
        )
        return Finding(
            source="deception",
            key=f"deception:{event.ip}:{day}",
            severity=sev,
            title=f"Decoy activity from {event.ip}"
                  + (" (canary triggered)" if event.kind == "canary" else ""),
            asset=event.ip,
            detail=detail,
        )

    def _add_offender(self, ip: str) -> None:
        seen = set()
        if self.blocklist_path.exists():
            seen = {ln.strip() for ln in self.blocklist_path.read_text().splitlines() if ln.strip()}
        if ip not in seen:
            with self.blocklist_path.open("a") as fh:
                fh.write(ip + "\n")

    def _alert(self, finding: Finding) -> None:
        # Reuse the normal channels for a concise, real-time alert.
        text = (f"# Vigil sensor alert\n\n🔴 {finding.title} (id {short_fp(finding.fingerprint)})"
                f"\n\n{finding.detail}\n")
        try:
            deliver(text, self.config.notify, has_news=True, findings=[finding],
                    org=self.config.organization)
        except Exception:
            pass   # an alert failure must never take the sensor down

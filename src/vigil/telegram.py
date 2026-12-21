"""Telegram: alert buttons and a listener that turns button taps into triage.

Every alert sent to Telegram carries, for up to MAX_BUTTONS findings, two inline
buttons: "Resolved" and "Not relevant". Tapping one sends a callback to the bot;
`vigil telegram-listen` long-polls for those callbacks and sets the finding's
status in the local state (audit-logged), exactly like `vigil findings resolve`.

The listener is deliberately narrow. It acts only on callbacks whose chat is the
configured `telegram_chat_id`, only on callback data matching CALLBACK_RE, and the
only thing it can ever do is change a finding's triage status (plus answer `/open`
with the list of open findings). It never runs commands. The bot token never
appears in log lines: errors are logged by type and HTTP status only.
"""

from __future__ import annotations

import logging
import os
import re
import time
from pathlib import Path
from typing import Callable

import httpx

from .models import Finding, Severity
from .state import AmbiguousFingerprint, FindingNotFound, State, short_fp

log = logging.getLogger("vigil.telegram")

API = "https://api.telegram.org/bot{token}/{method}"
MAX_BUTTONS = 8          # findings with buttons per message; the rest via `vigil findings`
FP_LEN = 12              # fingerprint chars carried in callback data
POLL_TIMEOUT = 50        # seconds Telegram holds a getUpdates request open
MAX_BACKOFF = 300

# v1:<action>:<12 hex chars>. Anything else is rejected without being acted on.
CALLBACK_RE = re.compile(r"\Av1:([rio]):([0-9a-f]{12})\Z")
ACTION_STATUS = {"r": "resolved", "i": "ignored", "o": "open"}
STATUS_ACTION = {v: k for k, v in ACTION_STATUS.items()}
OPEN_CMD_RE = re.compile(r"\A/open(@[A-Za-z0-9_]{1,64})?\Z")

ICON = {
    Severity.CRITICAL: "🔴", Severity.HIGH: "🟠", Severity.MEDIUM: "🟡",
    Severity.LOW: "🔵", Severity.INFO: "⚪",
}
REST_NOTE = "Manage the rest with `vigil findings`."


class TelegramError(RuntimeError):
    """A Telegram API call failed. The message never contains the bot token."""


# --- callback data and keyboards ---------------------------------------------
def callback_data(status: str, fingerprint: str) -> str:
    return f"v1:{STATUS_ACTION[status]}:{fingerprint[:FP_LEN]}"


def parse_callback(data: object) -> tuple[str, str] | None:
    """Return (status, fingerprint prefix) for valid callback data, else None."""
    if not isinstance(data, str) or len(data.encode()) > 64:
        return None
    m = CALLBACK_RE.match(data)
    if not m:
        return None
    return ACTION_STATUS[m.group(1)], m.group(2)


def keyboard_row(fingerprint: str, status: str = "open") -> list[dict]:
    """The buttons for one finding, given its current status."""
    fp = short_fp(fingerprint)
    if status == "resolved":
        return [{"text": f"✅ Marked resolved {fp}", "callback_data": callback_data("resolved", fingerprint)},
                {"text": f"↩️ Reopen {fp}", "callback_data": callback_data("open", fingerprint)}]
    if status == "ignored":
        return [{"text": f"🙈 Marked not relevant {fp}", "callback_data": callback_data("ignored", fingerprint)},
                {"text": f"↩️ Reopen {fp}", "callback_data": callback_data("open", fingerprint)}]
    return [{"text": f"✅ Resolved {fp}", "callback_data": callback_data("resolved", fingerprint)},
            {"text": f"🙈 Not relevant {fp}", "callback_data": callback_data("ignored", fingerprint)}]


def keyboard(fingerprints: list[str]) -> dict:
    return {"inline_keyboard": [keyboard_row(fp) for fp in fingerprints[:MAX_BUTTONS]]}


def update_keyboard(markup: dict | None, fp_prefix: str, status: str) -> dict | None:
    """Replace the row for one finding in an existing keyboard. None if not present."""
    rows = (markup or {}).get("inline_keyboard")
    if not isinstance(rows, list):
        return None
    out, hit = [], False
    for row in rows:
        datas = [b.get("callback_data", "") for b in row if isinstance(b, dict)]
        if any(isinstance(d, str) and d.endswith(":" + fp_prefix) for d in datas):
            out.append(keyboard_row(fp_prefix, status))
            hit = True
        else:
            out.append(row)
    return {"inline_keyboard": out} if hit else None


# --- sending -------------------------------------------------------------------
def _call(client: httpx.Client, token: str, method: str, payload: dict,
          timeout: float = 15) -> object:
    try:
        r = client.post(API.format(token=token, method=method), json=payload, timeout=timeout)
    except httpx.HTTPError as exc:
        raise TelegramError(f"Telegram {method} failed: {type(exc).__name__}") from None
    try:
        body = r.json()
    except ValueError:
        body = {}
    if r.status_code != 200 or not body.get("ok"):
        desc = str(body.get("description", ""))[:200].replace(token, "***") if token else ""
        raise TelegramError(f"Telegram {method} failed: HTTP {r.status_code} {desc}".rstrip())
    return body.get("result")


def send_alert(token: str, chat_id: str, text: str, findings: list[Finding] | None = None,
               client: httpx.Client | None = None) -> None:
    """Send an alert, with triage buttons for up to MAX_BUTTONS findings."""
    findings = findings or []
    if len(findings) > MAX_BUTTONS:
        note = f"\n\nButtons cover the first {MAX_BUTTONS} of {len(findings)}. {REST_NOTE}"
    else:
        note = ""
    payload: dict = {"chat_id": chat_id, "text": text[: 4000 - len(note)] + note}
    if findings:
        payload["reply_markup"] = keyboard([f.fingerprint for f in findings])
    own = client is None
    client = client or httpx.Client()
    try:
        _call(client, token, "sendMessage", payload)
    finally:
        if own:
            client.close()


def open_findings_text(state: State, limit: int = 30) -> tuple[str, list[str]]:
    """Text for `/open`, plus the fingerprints that get buttons."""
    rows = state.list_findings("open")
    if not rows:
        return "No open findings. ✅", []
    lines = [f"{len(rows)} open finding(s):", ""]
    for r in rows[:limit]:
        sev = Severity(int(r["severity"]))
        lines.append(f"{ICON[sev]} {short_fp(r['fingerprint'])}  {r['title']}  ({sev.label})")
    if len(rows) > limit:
        lines.append(f"... and {len(rows) - limit} more.")
    if len(rows) > MAX_BUTTONS:
        lines += ["", f"Buttons cover the first {MAX_BUTTONS}. {REST_NOTE}"]
    return "\n".join(lines)[:4000], [r["fingerprint"] for r in rows[:MAX_BUTTONS]]


# --- listener --------------------------------------------------------------------
class Listener:
    """Long-polls getUpdates and applies triage button taps from the configured chat."""

    def __init__(self, token: str, chat_id: str, state: State, offset_path: Path,
                 client: httpx.Client | None = None,
                 sleep: Callable[[float], None] = time.sleep):
        if not token or not str(chat_id).strip():
            raise ValueError("telegram_bot_token and telegram_chat_id must both be set")
        self.token = token
        self.chat_id = str(chat_id).strip()
        self.state = state
        self.offset_path = offset_path
        self.client = client or httpx.Client()
        self.sleep = sleep
        self.offset = self._load_offset()

    # offset persistence: Telegram re-delivers anything at or after the offset.
    def _load_offset(self) -> int:
        try:
            return int(self.offset_path.read_text().strip())
        except (OSError, ValueError):
            return 0

    def _save_offset(self) -> None:
        tmp = self.offset_path.with_suffix(".tmp")
        tmp.write_text(str(self.offset))
        os.replace(tmp, self.offset_path)

    def api(self, method: str, payload: dict, timeout: float = 15) -> object:
        return _call(self.client, self.token, method, payload, timeout)

    def _authorized(self, chat: object) -> bool:
        return isinstance(chat, dict) and str(chat.get("id", "")) == self.chat_id

    # one update ------------------------------------------------------------------
    def handle_update(self, update: dict) -> str:
        """Process one update. Returns a short outcome label (used by tests and logs)."""
        cq = update.get("callback_query")
        if isinstance(cq, dict):
            return self._handle_callback(cq)
        msg = update.get("message")
        if isinstance(msg, dict):
            return self._handle_message(msg)
        return "skipped"

    def _handle_callback(self, cq: dict) -> str:
        msg = cq.get("message") if isinstance(cq.get("message"), dict) else {}
        chat = msg.get("chat")
        if not self._authorized(chat):
            log.warning("ignored callback from unauthorized chat %s",
                        _safe_id(chat.get("id") if isinstance(chat, dict) else None))
            return "unauthorized"
        parsed = parse_callback(cq.get("data"))
        if parsed is None:
            log.warning("ignored callback with invalid data from the configured chat")
            self._answer(cq, "Not understood.")
            return "invalid"
        status, prefix = parsed
        actor = _safe_id((cq.get("from") or {}).get("id"))
        try:
            row = self.state.set_status(prefix, status, note="via Telegram",
                                        via="telegram", actor=f"telegram:{actor}")
        except (FindingNotFound, AmbiguousFingerprint, ValueError):
            log.warning("callback for unknown finding %s", prefix)
            self._answer(cq, "Unknown finding. Use `vigil findings`.")
            return "unknown"
        log.info("finding %s marked %s via Telegram", short_fp(row["fingerprint"]), status)
        label = {"resolved": "Marked resolved", "ignored": "Marked not relevant",
                 "open": "Reopened"}[status]
        self._answer(cq, f"{label}: {str(row['title'])[:150]}")
        markup = update_keyboard(msg.get("reply_markup"), prefix, status)
        if markup is not None and "message_id" in msg:
            try:
                self.api("editMessageReplyMarkup",
                         {"chat_id": chat["id"], "message_id": msg["message_id"],
                          "reply_markup": markup})
            except TelegramError as exc:
                log.warning("could not update the buttons: %s", exc)
        return status

    def _handle_message(self, msg: dict) -> str:
        text = msg.get("text")
        if not isinstance(text, str) or not OPEN_CMD_RE.match(text.strip()):
            return "skipped"
        if not self._authorized(msg.get("chat")):
            chat = msg.get("chat")
            log.warning("ignored /open from unauthorized chat %s",
                        _safe_id(chat.get("id") if isinstance(chat, dict) else None))
            return "unauthorized"
        body, fps = open_findings_text(self.state)
        payload: dict = {"chat_id": self.chat_id, "text": body}
        if fps:
            payload["reply_markup"] = keyboard(fps)
        self.api("sendMessage", payload)
        return "open-list"

    def _answer(self, cq: dict, text: str) -> None:
        if "id" not in cq:
            return
        try:
            self.api("answerCallbackQuery", {"callback_query_id": cq["id"], "text": text[:190]})
        except TelegramError as exc:
            log.warning("could not answer callback: %s", exc)

    # polling ---------------------------------------------------------------------
    def poll_once(self) -> int:
        updates = self.api("getUpdates",
                           {"offset": self.offset, "timeout": POLL_TIMEOUT,
                            "allowed_updates": ["callback_query", "message"]},
                           timeout=POLL_TIMEOUT + 15)
        if not isinstance(updates, list):
            return 0
        for u in updates:
            if not isinstance(u, dict) or not isinstance(u.get("update_id"), int):
                continue
            try:
                self.handle_update(u)
            except TelegramError as exc:
                log.warning("update %s: %s", u["update_id"], exc)
            except Exception as exc:  # one bad update must not stop the listener
                log.error("update %s failed: %s", u["update_id"], type(exc).__name__)
            # Advance past it either way, so a poison update is not retried forever.
            self.offset = max(self.offset, u["update_id"] + 1)
            self._save_offset()
        return len(updates)

    def run_forever(self, should_stop: Callable[[], bool] = lambda: False) -> None:
        failures = 0
        while not should_stop():
            try:
                self.poll_once()
                failures = 0
            except TelegramError as exc:
                failures += 1
                delay = min(MAX_BACKOFF, 2 ** min(failures, 9))
                hint = (" (another getUpdates poller or a webhook is using this bot)"
                        if "HTTP 409" in str(exc) else "")
                log.warning("%s%s; retrying in %ss", exc, hint, delay)
                self.sleep(delay)


def _safe_id(value: object) -> str:
    """Render a chat/user id for logs without echoing arbitrary attacker strings."""
    s = str(value)
    return s if re.fullmatch(r"-?\d{1,20}", s) else "?"

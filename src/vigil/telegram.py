"""Telegram: alert buttons and a listener that turns button taps into triage.

Every alert sent to Telegram carries, for up to MAX_BUTTONS findings, inline
buttons: "Resolved" and "Not relevant", plus "Send to tech" when a tech chat is
configured (`notify.tech_chat_id`). Tapping one sends a callback to the bot;
`vigil telegram-listen` long-polls for those callbacks and sets the finding's
status in the local state (audit-logged), exactly like `vigil findings resolve`.

"Send to tech" forwards the finding to the tech's chat with "I'll handle it" and
"Resolved" buttons; the tech's taps update the status and tell the owner.

The listener is deliberately narrow. Owner actions (resolve, ignore, reopen, send to
tech) are accepted only from the configured `telegram_chat_id`, tech actions (I'll
handle it, resolved by tech) only from `tech_chat_id`, and only callback data matching
CALLBACK_RE. The only things it can ever do are change a finding's triage status,
send the finding card to the tech chat, tell the owner what the tech did, and answer
`/open` with the open findings. It never runs commands. The bot token never appears
in log lines: errors are logged by type and HTTP status only.
"""

from __future__ import annotations

import html
import logging
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

import httpx

from .models import Finding, Severity
from .state import AmbiguousFingerprint, FindingNotFound, State, row_to_finding, short_fp
from .urgency import LEVELS, urgency

log = logging.getLogger("vigil.telegram")

API = "https://api.telegram.org/bot{token}/{method}"
MAX_BUTTONS = 8          # findings with buttons per message; the rest via `vigil findings`
FP_LEN = 12              # fingerprint chars carried in callback data
POLL_TIMEOUT = 50        # seconds Telegram holds a getUpdates request open
MAX_BACKOFF = 300

# v1:<action>:<12 hex chars>. Anything else is rejected without being acted on.
# r/i/o set a status (owner); t sends the finding to the tech (owner); h "I'll handle
# it" and d "Resolved" come from the tech chat. Messages sent before t/h/d existed only
# carry r/i/o, which keep working.
CALLBACK_RE = re.compile(r"\Av1:([riothd]):([0-9a-f]{12})\Z")
ACTION_STATUS = {"r": "resolved", "i": "ignored", "o": "open",
                 "t": "escalate", "h": "tech-handling", "d": "tech-resolved"}
STATUS_ACTION = {v: k for k, v in ACTION_STATUS.items()}
OWNER_ACTIONS = {"resolved", "ignored", "open", "escalate"}
TECH_ACTIONS = {"tech-handling", "tech-resolved"}
TECH_ON_IT = "tech on it"
RESOLVED_BY_TECH = "resolved by tech"
OPEN_CMD_RE = re.compile(r"\A/open(@[A-Za-z0-9_]{1,64})?\Z")

# One dot per severity on Telegram: red means "look now".
DOT = {
    Severity.CRITICAL: "🔴", Severity.HIGH: "🔴", Severity.MEDIUM: "🟠",
    Severity.LOW: "🟡", Severity.INFO: "⚪",
}
ICON = DOT   # kept for callers of the old name
MAX_LEN = 4096           # Telegram's limit for one message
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


def _btn(text: str, action: str, fingerprint: str) -> dict:
    return {"text": text, "callback_data": callback_data(action, fingerprint)}


def owner_rows(fingerprint: str, status: str = "open", level: int = 3, tech: bool = False,
               tech_name: str = "your tech") -> list[list[dict]]:
    """The owner's buttons for one finding.

    Without a tech chat: one row, "Resolved" + "Not relevant" (as before). With one:
    "🆘 Send to tech" + "✅ Done" ("✅ OK, it's ours" for FYI findings), then
    "🙈 Not relevant" with the id on its own row.
    """
    if not tech or status in ("resolved", "ignored"):
        return [keyboard_row(fingerprint, status)]
    fp = short_fp(fingerprint)
    done = _btn("✅ OK, it's ours" if level <= 2 else "✅ Done", "resolved", fingerprint)
    if status == "escalated":
        first = _btn(f"🆘 Sent to {_cut(tech_name, 24)}", "escalate", fingerprint)
    else:
        first = _btn("🆘 Send to tech", "escalate", fingerprint)
    return [[first, done], [_btn(f"🙈 Not relevant · {fp}", "ignored", fingerprint)]]


def tech_rows(fingerprint: str, stage: str = "new") -> list[list[dict]]:
    """The tech's buttons: stage "new", "handling" (tapped I'll handle it) or "resolved"."""
    if stage == "resolved":
        return [[_btn("✅ Marked resolved", "tech-resolved", fingerprint)]]
    handle = "👍 You're on it" if stage == "handling" else "👍 I'll handle it"
    return [[_btn(handle, "tech-handling", fingerprint),
             _btn("✅ Resolved", "tech-resolved", fingerprint)]]


def keyboard(fingerprints: list[str], tech: bool = False, levels: dict[str, int] | None = None,
             statuses: dict[str, str] | None = None, tech_name: str = "your tech") -> dict:
    rows: list[list[dict]] = []
    for fp in fingerprints[:MAX_BUTTONS]:
        rows += owner_rows(fp, (statuses or {}).get(fp, "open"), (levels or {}).get(fp, 3),
                           tech, tech_name)
    return {"inline_keyboard": rows}


def update_keyboard(markup: dict | None, fp_prefix: str,
                    new: str | list[list[dict]]) -> dict | None:
    """Replace the row(s) for one finding in an existing keyboard. None if not present.

    `new` is a status (old one-row layout) or the replacement rows. Works on messages
    with one row per finding (older alerts) and with two.
    """
    rows = (markup or {}).get("inline_keyboard")
    if not isinstance(rows, list):
        return None
    repl = [keyboard_row(fp_prefix, new)] if isinstance(new, str) else new
    out, hit = [], False
    for row in rows:
        datas = [b.get("callback_data", "") for b in row if isinstance(b, dict)] \
            if isinstance(row, list) else []
        if any(isinstance(d, str) and d.endswith(":" + fp_prefix) for d in datas):
            if not hit:
                out.extend(repl)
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
               client: httpx.Client | None = None, org: str = "", tech: bool = False,
               tech_name: str = "your tech") -> None:
    """Send an alert, with triage buttons for up to MAX_BUTTONS findings.

    With findings, the message is the phone-friendly HTML card layout of
    `format_alert`; `text` (the Markdown report) is only sent, as plain text,
    when there are no findings to format.
    """
    findings = findings or []
    if findings:
        body, fps = format_alert(findings, org=org)
        payload: dict = {"chat_id": chat_id, "text": body, "parse_mode": "HTML",
                         "disable_web_page_preview": True}
        if fps:
            levels = {f.fingerprint: urgency(f)[0] for f in findings}
            payload["reply_markup"] = keyboard(fps, tech=tech, levels=levels,
                                               tech_name=tech_name)
    else:
        payload = {"chat_id": chat_id, "text": _fit(text)}
    own = client is None
    client = client or httpx.Client()
    try:
        _call(client, token, "sendMessage", payload)
    finally:
        if own:
            client.close()


# --- message formatting (Telegram HTML) -----------------------------------------
def _tg_len(s: str) -> int:
    """Length as Telegram counts it (UTF-16 code units), measured on the raw HTML."""
    return len(s.encode("utf-16-le")) // 2


def _fit(s: str, limit: int = MAX_LEN) -> str:
    while _tg_len(s) > limit:
        s = s[: max(0, len(s) - (_tg_len(s) - limit) - 1)] + "…"
    return s


def _cut(s: str, n: int) -> str:
    s = re.sub(r"\s+", " ", str(s or "")).strip()
    return s if len(s) <= n else s[: n - 1].rstrip() + "…"


def _e(s: str, n: int = 300) -> str:
    """Shorten, then escape: every dynamic string goes through here."""
    return html.escape(_cut(s, n), quote=False)


def _kev_object(f: Finding) -> str:
    cve, _, rest = f.key.partition(":")
    # The title carries the vendor's own spelling ("... in the wild: Fortinet FortiOS").
    marker = "exploited in the wild: "
    product = (f.title.split(marker, 1)[1] if marker in f.title
               else rest.replace(":", " ")).strip()
    return f"{cve} · {product}" if product else cve


def _plain(f: Finding) -> tuple[str, str, str, str]:
    """(plain title, key object, why it matters, what to do) for one finding.

    Plain-language text per source; it restates what the source already says and
    never adds numbers the finding does not carry. Unknown sources fall back to the
    finding's own title and the first sentence of its detail.
    """
    src = f.source
    if src == "ct-lookalike" and f.key.startswith("cert:"):
        return ("New certificate for your domain", f.asset,
                "A TLS certificate was issued for one of your names. Usually a normal "
                "renewal or a new service.",
                "If you did not expect it, find out who requested it.")
    if src == "ct-lookalike":
        return ("Lookalike domain got a certificate", f.key,
                "A name that imitates yours now has an HTTPS certificate. Phishing sites "
                "often get one shortly before they go live.",
                "Check it is not yours or a partner's. If not, warn your helpdesk and report "
                "it to the registrar's abuse contact.")
    if src == "kev-exposure":
        return ("Exploited vulnerability in software you run", _kev_object(f),
                "CISA lists it as actively exploited by attackers.",
                "Check whether you run an affected version. If so, patch or apply the vendor "
                "mitigation, then review logs.")
    if src == "breach-exposure":
        domain, _, breach = f.key.partition(":")
        return ("Your accounts appeared in a data breach",
                f"{domain} · {breach}" if breach else domain,
                "Leaked addresses attract targeted phishing and password reuse attacks.",
                "Warn the people involved, reset passwords where needed and enforce MFA.")
    if src == "deception":
        canary = "canary" in f.title.lower()
        return ("Canary token triggered" if canary else "Someone touched your decoy", f.asset,
                "Nothing legitimate reaches the decoys, so this is reconnaissance or an "
                "attack in progress.",
                "If the source is hostile, block it at your firewall or CDN "
                "(see vigil sensor blocklist).")
    if src == "discovery":
        return ("New subdomain discovered", f.asset,
                "Every new public host widens your attack surface.",
                "Confirm it should be public, is patched and is in your inventory.")
    if src == "exposure":
        return ("Exposure found on your host", f.asset,
                f.title, "Confirm it, fix it on the host, then re-run vigil scan.")
    if src == "code-check":
        cc = code_check_parts(f)
        return (cc["title"], f"{cc['rule']} · {cc['where']}", cc["why"], cc["fix_first"])
    first = re.split(r"(?<=[.!?])\s", (f.detail or "").strip(), maxsplit=1)[0]
    return (f.title, f.asset, first, "See the report for details.")


def code_check_parts(f: Finding) -> dict:
    """Pieces of a code-check finding, parsed from what the engine wrote (no new facts).

    The detail is "<why> Where: <path> line(s) ... [Details: ...] Fix: <fix>
    Confidence: <c>. Rule urgency: <n>." and the key is "<RULE>:<path>:<anchor>".
    """
    rule, _, rest = f.key.partition(":")
    path = rest.rsplit(":", 1)[0]
    d = f.detail or ""
    why = d.split(" Where: ", 1)[0].strip()
    where_m = re.search(r"Where: (.+?)\.(?: Details:| Fix:)", d)
    fix_m = re.search(r" Fix: (.+?) Confidence:", d)
    fix = fix_m.group(1).strip() if fix_m else ""
    title = re.sub(r"^[A-Z]+-\d{3}\s+", "", f.title).split(" · ", 1)[0]
    line_m = re.search(r":(\d+)$", f.title)
    return {"rule": rule, "path": path, "line": line_m.group(1) if line_m else "",
            "where": f"{path}:{line_m.group(1)}" if line_m else path,
            "where_full": where_m.group(1) if where_m else path, "why": why, "fix": fix,
            "fix_first": re.split(r"(?<=[.!?])\s", fix, maxsplit=1)[0] if fix else "",
            "title": title}


def _urgency_line(f: Finding) -> str:
    _, text = urgency(f)
    bar, _, label = text.partition(" ")
    return f"{bar} <b>{label}</b>"


def _card(f: Finding, todo_line: bool = True) -> str:
    title, obj, why, todo = _plain(f)
    lines = [f"{DOT[f.severity]} <b>{_e(title, 120)}</b>"]
    if obj:
        lines.append(f"<code>{_e(obj, 160)}</code>")
    lines.append(_urgency_line(f))
    if why:
        lines.append(f"<i>Why it matters:</i> {_e(why, 300)}")
    if todo and todo_line:
        lines.append(f"<i>What to do:</i> {_e(todo, 300)}")
    tail = f"{f.severity.label} · id <code>{_e(short_fp(f.fingerprint), 24)}</code>"
    if f.url.startswith(("https://", "http://")):
        tail += f' · <a href="{html.escape(f.url[:500], quote=True)}">details</a>'
    lines.append(tail)
    return "\n".join(lines)


def _assemble(head: str, blocks: list[str], foot: str, more: Callable[[int], str],
              extra: int = 0) -> tuple[str, int]:
    """Join as many blocks as fit in one message; returns (text, blocks used).

    `more(n)` renders the "+n more" line for blocks left out (plus `extra` items
    that never had a block).
    """
    used: list[str] = []
    for i, b in enumerate(blocks):
        left = len(blocks) - i - 1 + extra
        tail = ([more(left)] if left else []) + [foot]
        candidate = "\n\n".join([head, *used, b, *tail])
        if _tg_len(candidate) > MAX_LEN:
            break
        used.append(b)
    left = len(blocks) - len(used) + extra
    text = "\n\n".join([head, *used, *([more(left)] if left else []), foot])
    return _fit(text), len(used)


def format_alert(findings: list[Finding], org: str = "",
                 now: datetime | None = None) -> tuple[str, list[str]]:
    """One run as a Telegram HTML message, plus the fingerprints that get buttons.

    Cards are shown for at most MAX_BUTTONS findings (each card has its button row);
    the rest are summarised as "+N more". The result never exceeds MAX_LEN.
    """
    if not findings:
        return "", []
    # Most urgent first; within a level, most severe first.
    findings = sorted(findings, key=lambda f: (-urgency(f)[0], -f.severity))
    n = len(findings)
    worst = max(f.severity for f in findings)
    head = f"{DOT[worst]} <b>Vigil · {n} new signal{'s' if n != 1 else ''}</b>"
    if all(f.source == "code-check" for f in findings):
        assets = sorted({f.asset for f in findings})
        head = (f"{DOT[worst]} <b>Vigil code-check · {n} new finding{'s' if n != 1 else ''}</b>"
                f"\n📁 {_e(', '.join(assets), 120)}")
        counts = {k: 0 for k in (5, 4, 3, 2)}
        for f in findings:
            counts[urgency(f)[0]] += 1
        head += "\n" + " · ".join(f"{LEVELS[k][0][:1]} {counts[k]} {LEVELS[k][1].lower()}"
                                   for k in (5, 4, 3, 2) if counts[k])
    if org and org != "my-org":
        head += f"\n🏢 {_e(org, 80)}"
    day = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%d")
    foot = f"📅 {day} · Reply /open to see open findings"
    cards = [_card(f) for f in findings[:MAX_BUTTONS]]
    extra = n - len(cards)

    def more(left: int) -> str:
        return (f"➕ <b>+{left} more</b>, see the report, /open or "
                "<code>vigil findings</code>.")

    text, used = _assemble(head, cards, foot, more, extra)
    return text, [f.fingerprint for f in findings[:used]]


def open_findings_text(state: State, limit: int = 30,
                       tech_name: str = "your tech") -> tuple[str, list[str]]:
    """HTML for `/open`, plus the fingerprints that get buttons.

    Lists open findings and those sent to the tech (marked 🆘), most urgent first.
    """
    rows = state.list_findings(("open", "escalated"))
    if not rows:
        return "✅ <b>No open findings.</b>", []
    rows = sorted(rows, key=lambda r: (-urgency(row_to_finding(r))[0], -int(r["severity"])))
    n = len(rows)
    head = f"📋 <b>{n} open finding{'s' if n != 1 else ''}</b>"
    k = sum(1 for r in rows if r["status"] == "escalated")
    if k:
        head += f"\n🆘 {k} with {_e(tech_name, 40)}"
    blocks = []
    for r in rows[:limit]:
        f = row_to_finding(r)
        title, obj, _, _ = _plain(f)
        line = f"{DOT[f.severity]} <b>{_e(title, 120)}</b>"
        if obj:
            line += f"\n<code>{_e(obj, 120)}</code>"
        line += "\n" + _urgency_line(f)
        if r["status"] == "escalated":
            on_it = (r["status_note"] or "") == TECH_ON_IT
            line += (f"\n🆘 {_e(tech_name, 40)} is on it" if on_it
                     else f"\n🆘 Sent to {_e(tech_name, 40)}")
        line += f"\n{f.severity.label} · id <code>{_e(short_fp(r['fingerprint']), 24)}</code>"
        blocks.append(line)
    extra = n - len(blocks)
    foot = (f"Buttons cover the first {MAX_BUTTONS}. "
            "Manage the rest with <code>vigil findings</code>."
            if n > MAX_BUTTONS else "Tap a button to triage.")

    def more(left: int) -> str:
        return f"➕ <b>+{left} more</b>, see <code>vigil findings</code>."

    text, used = _assemble(head, blocks, foot, more, extra)
    return text, [r["fingerprint"] for r in rows[: min(used, MAX_BUTTONS)]]


# --- escalation to the tech ---------------------------------------------------------
def tech_steps(f: Finding) -> list[str]:
    """Short, concrete steps for the tech, per source. Restates the finding; adds no facts."""
    src, key, asset = f.source, f.key, f.asset
    if src == "ct-lookalike" and key.startswith("cert:"):
        return [f"Open the certificate on crt.sh and note the issuer and date for {asset}.",
                "Confirm the customer or their provider requested it (renewal, new service).",
                "If nobody did: ask the CA to revoke it and check who can change their DNS."]
    if src == "ct-lookalike":
        return [f"Check whether {key} belongs to the customer or a partner (WHOIS, ask them).",
                "If not: report it to the registrar's abuse contact and to the certificate "
                "authority.",
                "Warn their staff about mails and links to this name; block it in their mail "
                "and DNS filters if you can."]
    if src == "kev-exposure":
        obj = _kev_object(f)
        return [f"Find where {obj.split(' · ', 1)[-1]} runs and which version.",
                "If the version is affected: apply the vendor fix or mitigation (see the "
                "CVE link).",
                "Check logs on that system for signs of compromise since the CVE was "
                "published."]
    if src == "breach-exposure":
        return ["Identify the affected accounts (listed in the detail below).",
                "Reset passwords where passwords leaked and make sure MFA is on.",
                "Warn those users about targeted phishing."]
    if src == "deception":
        steps = [f"Look up who owns {asset}.",
                 "If it is hostile, block it at the firewall or CDN "
                 "(the list is in `vigil sensor blocklist`)."]
        if "canary" in f.title.lower():
            steps.append("A canary token was used: find where it was planted and treat that "
                         "system as compromised.")
        return steps
    if src == "discovery":
        return [f"Confirm {asset} should be public.",
                "Make sure it is patched and in the inventory, or take it offline."]
    if src == "exposure":
        return [f"Reproduce the issue on {asset}.",
                "Fix it on the host or its configuration.",
                "Ask the customer to re-run `vigil scan` (or run it) to confirm."]
    if src == "code-check":
        cc = code_check_parts(f)
        steps = [f"Open {cc['where']} ({cc['rule']}). All places: {cc['where_full']}."]
        if cc["fix"]:
            steps.append(cc["fix"])
        steps.append("Re-run `vigil code-check` on the repo: the finding resolves itself once "
                     "the rule no longer matches." + (f" Docs: {f.url}" if f.url else ""))
        return steps
    _, _, _, todo = _plain(f)
    return [todo or "See the detail below."]


def escalation_text(f: Finding, org: str = "", sender: str = "",
                    at: datetime | None = None) -> str:
    """The message the tech receives when the owner taps Send to tech (Telegram HTML)."""
    who = _e(org, 80) if org and org != "my-org" else "Your customer"
    when = (at or datetime.now().astimezone()).strftime("%H:%M")
    head = f"🆘 <b>{who} asked for help</b>\n" + (
        f"Sent by {_e(sender, 60)} at {when}" if sender else f"Sent at {when}")
    steps = "<b>Steps</b>\n" + "\n".join(
        f"{i}. {_e(step, 300)}" for i, step in enumerate(tech_steps(f), 1))
    parts = [head, _card(f, todo_line=False), steps]
    if f.detail:
        parts.append(f"<blockquote expandable>{_e(f.detail, 1500)}</blockquote>")
    parts.append(f"Tap 👍 I'll handle it so {who} knows, then ✅ Resolved when it is fixed.")
    return _fit("\n\n".join(parts))


def owner_notice(kind: str, f: Finding, tech_name: str) -> str:
    """What the owner is told after a tech tap: kind "handling" or "resolved"."""
    title, obj, _, _ = _plain(f)
    tech = _e(tech_name, 60)
    lead = f"✅ <b>{tech} is on it:</b>" if kind == "handling" else f"✅ <b>Fixed by {tech}:</b>"
    text = f"{lead} {_e(title, 120)}"
    if obj:
        text += f"\n<code>{_e(obj, 160)}</code>"
    return text


# --- listener --------------------------------------------------------------------
class Listener:
    """Long-polls getUpdates and applies button taps: owner taps from the configured
    chat, tech taps from the tech chat (when one is set)."""

    def __init__(self, token: str, chat_id: str, state: State, offset_path: Path,
                 client: httpx.Client | None = None,
                 sleep: Callable[[float], None] = time.sleep,
                 tech_chat_id: str = "", tech_name: str = "your tech", org: str = "",
                 org_contact_name: str = "",
                 now: Callable[[], datetime] = lambda: datetime.now().astimezone()):
        if not token or not str(chat_id).strip():
            raise ValueError("telegram_bot_token and telegram_chat_id must both be set")
        self.token = token
        self.chat_id = str(chat_id).strip()
        self.tech_chat_id = str(tech_chat_id or "").strip()
        self.tech_name = (tech_name or "").strip() or "your tech"
        self.org = org
        self.org_contact_name = org_contact_name
        self.now = now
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

    def _is_tech(self, chat: object) -> bool:
        return (bool(self.tech_chat_id) and isinstance(chat, dict)
                and str(chat.get("id", "")) == self.tech_chat_id)

    def _owner_rows(self, row) -> list[list[dict]]:
        level = urgency(row_to_finding(row))[0]
        return owner_rows(row["fingerprint"], row["status"], level, bool(self.tech_chat_id),
                          self.tech_name)

    def _keyboard_for(self, fps: list[str]) -> dict:
        rows: list[list[dict]] = []
        for fp in fps[:MAX_BUTTONS]:
            rows += self._owner_rows(self.state.get(fp))
        return {"inline_keyboard": rows}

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
        owner, tech = self._authorized(chat), self._is_tech(chat)
        if not (owner or tech):
            log.warning("ignored callback from unauthorized chat %s",
                        _safe_id(chat.get("id") if isinstance(chat, dict) else None))
            return "unauthorized"
        parsed = parse_callback(cq.get("data"))
        if parsed is None:
            log.warning("ignored callback with invalid data from the configured chat")
            self._answer(cq, "Not understood.")
            return "invalid"
        action, prefix = parsed
        if (action in OWNER_ACTIONS and not owner) or (action in TECH_ACTIONS and not tech):
            log.warning("ignored %s from a chat that may not do it", action)
            self._answer(cq, "Not allowed from this chat.")
            return "forbidden"
        actor = f"telegram:{_safe_id((cq.get('from') or {}).get('id'))}"
        try:
            row = self.state.get(prefix)
        except (FindingNotFound, AmbiguousFingerprint, ValueError):
            log.warning("callback for unknown finding %s", prefix)
            self._answer(cq, "Unknown finding. Use `vigil findings`.")
            return "unknown"
        if action == "escalate":
            return self._escalate(cq, msg, row, actor)
        if action in TECH_ACTIONS:
            return self._tech_action(cq, msg, row, action, actor)
        status = action
        row = self.state.set_status(row["fingerprint"], status, note="via Telegram",
                                    via="telegram", actor=actor)
        log.info("finding %s marked %s via Telegram", short_fp(row["fingerprint"]), status)
        label = {"resolved": "Marked resolved", "ignored": "Marked not relevant",
                 "open": "Reopened"}[status]
        self._answer(cq, f"{label}: {str(row['title'])[:150]}")
        self._edit_rows(msg, prefix, self._owner_rows(row))
        return status

    def _escalate(self, cq: dict, msg: dict, row, actor: str) -> str:
        """Owner tapped Send to tech: forward the card to the tech chat."""
        if not self.tech_chat_id:
            self._answer(cq, "No tech is set up. Run `vigil telegram-setup --tech`.")
            return "no-tech"
        fp = row["fingerprint"]
        if row["status"] == "escalated":
            self._answer(cq, f"Already sent to {self.tech_name}.")
            return "already"
        f = row_to_finding(row)
        sender = str((cq.get("from") or {}).get("first_name") or "").strip() \
            or self.org_contact_name
        try:
            self.api("sendMessage", {
                "chat_id": self.tech_chat_id,
                "text": escalation_text(f, self.org, sender, self.now()),
                "parse_mode": "HTML", "disable_web_page_preview": True,
                "reply_markup": {"inline_keyboard": tech_rows(fp, "new")}})
        except TelegramError as exc:
            log.warning("could not send to the tech chat: %s", exc)
            self._answer(cq, f"Could not reach {self.tech_name}. Try again later.")
            return "error"
        row = self.state.set_status(fp, "escalated", note=f"sent to {self.tech_name}",
                                    via="telegram", actor=actor)
        log.info("finding %s sent to the tech", short_fp(fp))
        self._answer(cq, f"Sent to {self.tech_name}")
        self._edit_rows(msg, fp[:FP_LEN], self._owner_rows(row))
        return "escalated"

    def _tech_action(self, cq: dict, msg: dict, row, action: str, actor: str) -> str:
        """The tech tapped I'll handle it ("tech-handling") or Resolved ("tech-resolved")."""
        fp, status, note = row["fingerprint"], row["status"], row["status_note"] or ""
        if action == "tech-handling":
            if status in ("resolved", "ignored"):
                self._answer(cq, "Already closed, nothing to do.")
                self._edit_rows(msg, fp[:FP_LEN], tech_rows(fp, "resolved"))
                return "closed"
            if status == "escalated" and note == TECH_ON_IT:
                self._answer(cq, "Already noted. Thanks!")
                return "already"
            row = self.state.set_status(fp, "escalated", note=TECH_ON_IT, via="telegram",
                                        actor=actor)
            kind, stage, reply = "handling", "handling", "Thanks, they have been told."
        else:
            if status == "resolved":
                self._answer(cq, "Already resolved.")
                self._edit_rows(msg, fp[:FP_LEN], tech_rows(fp, "resolved"))
                return "already"
            row = self.state.set_status(fp, "resolved", note=RESOLVED_BY_TECH, via="telegram",
                                        actor=actor)
            kind, stage, reply = "resolved", "resolved", "Marked resolved, they have been told."
        log.info("finding %s: %s by the tech", short_fp(fp), action)
        try:
            self.api("sendMessage", {"chat_id": self.chat_id,
                                     "text": owner_notice(kind, row_to_finding(row),
                                                          self.tech_name),
                                     "parse_mode": "HTML", "disable_web_page_preview": True})
        except TelegramError as exc:
            log.warning("could not tell the owner: %s", exc)
        self._answer(cq, reply)
        self._edit_rows(msg, fp[:FP_LEN], tech_rows(fp, stage))
        return action

    def _edit_rows(self, msg: dict, prefix: str, rows: list[list[dict]]) -> None:
        markup = update_keyboard(msg.get("reply_markup"), prefix[:FP_LEN], rows)
        chat = msg.get("chat")
        if markup is None or "message_id" not in msg or not isinstance(chat, dict):
            return
        try:
            self.api("editMessageReplyMarkup",
                     {"chat_id": chat["id"], "message_id": msg["message_id"],
                      "reply_markup": markup})
        except TelegramError as exc:
            log.warning("could not update the buttons: %s", exc)

    def _handle_message(self, msg: dict) -> str:
        text = msg.get("text")
        if not isinstance(text, str) or not OPEN_CMD_RE.match(text.strip()):
            return "skipped"
        if not self._authorized(msg.get("chat")):
            chat = msg.get("chat")
            log.warning("ignored /open from unauthorized chat %s",
                        _safe_id(chat.get("id") if isinstance(chat, dict) else None))
            return "unauthorized"
        body, fps = open_findings_text(self.state, tech_name=self.tech_name)
        payload: dict = {"chat_id": self.chat_id, "text": body, "parse_mode": "HTML",
                         "disable_web_page_preview": True}
        if fps:
            payload["reply_markup"] = self._keyboard_for(fps)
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

    def run_forever(self, should_stop: Callable[[], bool] = lambda: False,
                    each_poll: Callable[[], object] = lambda: None) -> None:
        failures = 0
        while not should_stop():
            try:
                each_poll()
            except Exception as exc:  # the buttons must keep working
                log.error("self-check failed: %s", type(exc).__name__)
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

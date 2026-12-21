"""`vigil telegram-setup`: connect a Telegram bot and chat without hunting for ids.

The person still creates the bot with @BotFather (only they can, from their own
Telegram account). Everything after that is done here:

1. the token is checked with getMe;
2. a random one-time code is put in a deep link (t.me/<bot>?start=<code>, or
   ?startgroup=<code> for a group). Opening it and pressing Start sends
   "/start <code>" to the bot, and only the chat that sends that exact code is
   bound, so a stranger who messages the bot cannot slip into the setup;
3. the token and chat id go into a `.env` next to the config (mode 600), and
   vigil.yaml is pointed at ${TELEGRAM_BOT_TOKEN} / ${TELEGRAM_CHAT_ID}.

With `--tech` the same flow binds the tech's chat instead (the person who receives
"Send to tech" requests, who opens the link on their own phone): it is saved as
TELEGRAM_TECH_CHAT_ID and vigil.yaml gets `notify.tech_chat_id: ${TELEGRAM_TECH_CHAT_ID}`.

The token is never printed, and errors never contain it.
"""

from __future__ import annotations

import html
import os
import re
import secrets
import time
from pathlib import Path
from typing import Callable

import httpx
import yaml

from .telegram import TelegramError, _call

TOKEN_RE = re.compile(r"\A\d{5,16}:[A-Za-z0-9_-]{30,64}\Z")
TOKEN_PLACEHOLDER = "${TELEGRAM_BOT_TOKEN}"
CHAT_PLACEHOLDER = "${TELEGRAM_CHAT_ID}"
TECH_PLACEHOLDER = "${TELEGRAM_TECH_CHAT_ID}"
OWNER_KEYS = {"telegram_bot_token": TOKEN_PLACEHOLDER, "telegram_chat_id": CHAT_PLACEHOLDER}
TECH_KEYS = {"tech_chat_id": TECH_PLACEHOLDER}
DEFAULT_WAIT = 120          # seconds to wait for the user to press Start
LONG_POLL = 25              # seconds per getUpdates request


class SetupError(RuntimeError):
    """A setup step failed; the message is meant for the person running it."""


def make_client() -> httpx.Client:
    return httpx.Client()


# --- token ---------------------------------------------------------------------
def check_token_format(token: str) -> None:
    if not TOKEN_RE.match(token or ""):
        raise SetupError("That does not look like a bot token. It should look like "
                         "123456789:AA... (copy the whole line BotFather sent you).")


def get_me(client: httpx.Client, token: str) -> dict:
    """Validate the token; returns the bot's getMe result."""
    check_token_format(token)
    try:
        me = _call(client, token, "getMe", {})
    except TelegramError as exc:
        msg = str(exc)
        if "HTTP 401" in msg or "HTTP 404" in msg:
            raise SetupError("Telegram rejected this token. Copy it again from @BotFather "
                             "(/mybots, pick the bot, API Token).") from None
        raise SetupError(f"Could not reach Telegram to check the token ({msg}). "
                         "Check your internet connection and try again.") from None
    if not isinstance(me, dict) or not me.get("username"):
        raise SetupError("Telegram answered getMe without a bot username.")
    return me


# --- deep links ----------------------------------------------------------------
def new_code() -> str:
    """A one-time code for the deep link: 12 URL-safe chars (Telegram allows A-Za-z0-9_-)."""
    return secrets.token_urlsafe(9)


def deep_links(bot_username: str, code: str) -> tuple[str, str]:
    """(private chat link, add-to-group link)."""
    return (f"https://t.me/{bot_username}?start={code}",
            f"https://t.me/{bot_username}?startgroup={code}")


def is_start_with_code(text: object, code: str, bot_username: str) -> bool:
    """True for exactly "/start <code>" or "/start@<bot> <code>"."""
    if not isinstance(text, str):
        return False
    m = re.fullmatch(r"/start(?:@([A-Za-z0-9_]{1,64}))?\s+(\S+)", text.strip())
    if not m:
        return False
    if m.group(1) and m.group(1).lower() != bot_username.lower():
        return False
    return secrets.compare_digest(m.group(2), code)


def qr_text(link: str) -> str | None:
    """A terminal QR code for the link, only if the optional `qrcode` package is installed."""
    try:
        import io

        import qrcode  # type: ignore[import-not-found]
    except ImportError:
        return None
    try:
        qr = qrcode.QRCode(border=1)
        qr.add_data(link)
        buf = io.StringIO()
        qr.print_ascii(out=buf, invert=True)
        return buf.getvalue()
    except Exception:
        return None


# --- finding the chat ----------------------------------------------------------
def _update_message(update: dict) -> dict | None:
    for key in ("message", "channel_post"):
        if isinstance(update.get(key), dict):
            return update[key]
    return None


def _update_chat(update: dict) -> dict | None:
    msg = _update_message(update)
    if msg and isinstance(msg.get("chat"), dict):
        return msg["chat"]
    member = update.get("my_chat_member")
    if isinstance(member, dict) and isinstance(member.get("chat"), dict):
        return member["chat"]
    return None


def describe_chat(chat: dict) -> str:
    kind = str(chat.get("type", "chat"))
    if chat.get("title"):
        name = str(chat["title"])
    elif chat.get("username"):
        name = "@" + str(chat["username"])
    else:
        name = " ".join(str(chat.get(k, "")) for k in ("first_name", "last_name")).strip()
    return f"{name or 'unnamed'} ({kind}, id {chat.get('id')})"


def wait_for_chats(client: httpx.Client, token: str, bot_username: str, code: str | None,
                   wait: float = DEFAULT_WAIT,
                   clock: Callable[[], float] = time.monotonic) -> list[dict]:
    """Poll getUpdates until a chat shows up, or `wait` seconds pass.

    With a `code`, only the chat that sent "/start <code>" counts and it is returned
    alone. Without one (the --any-chat fallback), every chat that wrote to the bot
    or added it to a group is returned, for the person to choose from.
    """
    deadline = clock() + wait
    offset = 0
    chats: dict[str, dict] = {}
    try:
        while not chats:
            left = deadline - clock()
            if left <= 0:
                break
            updates = _call(client, token, "getUpdates",
                            {"offset": offset, "timeout": int(min(LONG_POLL, max(1, left))),
                             "allowed_updates": ["message", "channel_post", "my_chat_member"]},
                            timeout=min(LONG_POLL, max(1, left)) + 15)
            for u in updates if isinstance(updates, list) else []:
                if not isinstance(u, dict) or not isinstance(u.get("update_id"), int):
                    continue
                offset = max(offset, u["update_id"] + 1)
                chat = _update_chat(u)
                if not chat or "id" not in chat:
                    continue
                if code is not None:
                    msg = _update_message(u) or {}
                    if is_start_with_code(msg.get("text"), code, bot_username):
                        chats = {str(chat["id"]): chat}
                        break
                else:
                    chats.setdefault(str(chat["id"]), chat)
    except TelegramError as exc:
        if "HTTP 409" in str(exc):
            raise SetupError(
                "Telegram refused getUpdates: this bot has a webhook, or another program "
                "(for example a running `vigil telegram-listen`) is polling it. Stop it and "
                "run setup again.") from None
        raise SetupError(f"Could not read messages from Telegram ({exc}).") from None
    if offset:
        # Mark what we read as handled, so the listener does not see it again.
        try:
            _call(client, token, "getUpdates", {"offset": offset, "timeout": 0})
        except TelegramError:
            pass
    return list(chats.values())


def send_tech_test(client: httpx.Client, token: str, chat_id: str, scope: str) -> None:
    text = (f"✅ <b>You are connected as the tech for {html.escape(scope, quote=False)}.</b>\n"
            "When they tap 🆘 Send to tech on a Vigil alert, it arrives here with "
            "👍 I'll handle it and ✅ Resolved buttons.")
    try:
        _call(client, token, "sendMessage",
              {"chat_id": chat_id, "text": text, "parse_mode": "HTML"})
    except TelegramError as exc:
        raise SetupError(f"Could not send the test message ({exc}).") from None


def send_test(client: httpx.Client, token: str, chat_id: str, scope: str) -> None:
    text = (f"✅ <b>Vigil is connected.</b>\nAlerts for {html.escape(scope, quote=False)} "
            "will arrive here.\n\nReply /open any time to see open findings "
            "(needs <code>vigil telegram-listen</code> running).")
    try:
        _call(client, token, "sendMessage",
              {"chat_id": chat_id, "text": text, "parse_mode": "HTML"})
    except TelegramError as exc:
        raise SetupError(f"Could not send the test message ({exc}).") from None


# --- writing the config --------------------------------------------------------
def write_env(path: Path, values: dict[str, str]) -> None:
    """Set KEY=VALUE lines in a .env (create it if missing, keep other lines), mode 600."""
    lines = path.read_text().splitlines() if path.exists() else []
    done: set[str] = set()
    out = []
    for line in lines:
        key = line.split("=", 1)[0].strip()
        if key.startswith("export "):
            key = key[len("export "):].strip()
        if "=" in line and not line.lstrip().startswith("#") and key in values:
            if key in done:
                continue                      # drop duplicates of a key we set
            out.append(f"{key}={values[key]}")
            done.add(key)
        else:
            out.append(line)
    for key, val in values.items():
        if key not in done:
            out.append(f"{key}={val}")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write("\n".join(out) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def _notify_ok(raw: object, want: dict[str, str] | None = None) -> bool:
    notify = (raw or {}).get("notify") if isinstance(raw, dict) else None
    return (isinstance(notify, dict)
            and all(str(notify.get(k)) == v for k, v in (want or OWNER_KEYS).items()))


def ensure_yaml(path: Path, want: dict[str, str] | None = None) -> str:
    """Point notify.telegram_* (or the keys in `want`, e.g. TECH_KEYS) at the .env
    variables. Returns what happened:

    "ok" (already so), "updated", "missing" (no config file) or "manual" (could not
    edit it safely; nothing was written).
    """
    if not path.exists():
        return "missing"
    want = dict(want or OWNER_KEYS)
    text = path.read_text()
    try:
        if _notify_ok(yaml.safe_load(text), want):
            return "ok"
    except yaml.YAMLError:
        return "manual"
    keys_re = "|".join(re.escape(k) for k in want)
    lines = text.splitlines()
    notify_at = next((i for i, ln in enumerate(lines) if re.match(r"notify:\s*(#.*)?$", ln)), None)
    if notify_at is None and any(re.match(r"notify\s*:", ln) for ln in lines):
        return "manual"          # e.g. `notify: {}` on one line: leave it to the person
    if notify_at is None:
        lines += ["", "notify:"] + [f"  {k}: {v}" for k, v in want.items()]
    else:
        # The notify block: following lines that are indented, blank or comments.
        end = notify_at + 1
        indent = None
        while end < len(lines) and (not lines[end].strip() or lines[end][:1] in " \t"):
            if indent is None and lines[end].strip() and not lines[end].lstrip().startswith("#"):
                indent = lines[end][: len(lines[end]) - len(lines[end].lstrip())]
            end += 1
        indent = indent or "  "
        missing = dict(want)
        for i in range(notify_at + 1, end):
            m = re.match(rf"(\s+)({keys_re})\s*:", lines[i])
            if m and m.group(2) in missing:
                lines[i] = f"{m.group(1)}{m.group(2)}: {missing.pop(m.group(2))}"
        lines[notify_at + 1:notify_at + 1] = [f"{indent}{k}: {v}" for k, v in missing.items()]
    new = "\n".join(lines) + "\n"
    try:
        if not _notify_ok(yaml.safe_load(new), want):
            return "manual"
    except yaml.YAMLError:
        return "manual"
    path.write_text(new)
    return "updated"


def scope_label(config_path: Path) -> str:
    """Who the alerts are for: the organization, else the domains, from the config."""
    try:
        raw = yaml.safe_load(config_path.read_text()) or {}
    except (OSError, yaml.YAMLError):
        return "your domains"
    if not isinstance(raw, dict):
        return "your domains"
    org = str(raw.get("organization") or "").strip()
    if org and org != "my-org":
        return org
    domains = [str(d) for d in raw.get("domains") or [] if d]
    return ", ".join(domains[:3]) if domains else "your domains"

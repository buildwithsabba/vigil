"""Deliver the report: always to stdout, optionally to a file, Telegram and email."""

from __future__ import annotations

import smtplib
import sys
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path

from .config import NotifyConfig
from .models import Finding
from .state import State
from .telegram import send_alert


def deliver(text: str, cfg: NotifyConfig, has_news: bool,
            findings: list[Finding] | None = None, org: str = "",
            state: State | None = None) -> list[str]:
    """Deliver a report. `findings` (the new, open ones) get triage buttons on Telegram.
    With `state`, an alert that cannot be sent is kept and sent by a later run."""
    done = ["stdout"]
    print(text)
    if cfg.report_dir:
        d = Path(cfg.report_dir)
        d.mkdir(parents=True, exist_ok=True)
        name = datetime.now(timezone.utc).strftime("vigil-%Y%m%d-%H%M%S.md")
        (d / name).write_text(text)
        done.append(str(d / name))
    # Push channels only fire when there is something new, so quiet days stay quiet.
    if has_news:
        done += push(text, cfg, findings, org=org, state=state)
    return done


def channels(cfg: NotifyConfig) -> list[str]:
    """The push channels that are configured."""
    return (["telegram"] if cfg.telegram_bot_token and cfg.telegram_chat_id else []) + \
        (["email"] if cfg.email_enabled else [])


def push(text: str, cfg: NotifyConfig, findings: list[Finding] | None = None,
         org: str = "", state: State | None = None) -> list[str]:
    """Telegram (with triage buttons) and email, when configured. No stdout, no file.

    Without `state` a failing channel raises. With it, the failure is printed and audited,
    the other channel still gets the message, and the findings wait for `resend`.
    """
    done = []
    fps = [f.fingerprint for f in findings or []]
    if state:                        # first, so that a crash while sending loses nothing
        for ch in channels(cfg):
            state.queue_alerts(ch, fps)
    for ch in channels(cfg):
        try:
            _send(ch, text, cfg, findings, org)
        except Exception as exc:
            if state is None:
                raise
            print(f"⚠️ {ch}: not sent ({type(exc).__name__}); Vigil will try again on the "
                  "next run.", file=sys.stderr)
            state.audit("notify.error", ch, {"error": type(exc).__name__, "findings": len(fps)})
            continue
        if state:
            state.alerts_sent(ch, fps)
        done.append(ch)
    return done


def resend(cfg: NotifyConfig, state: State, org: str = "") -> list[str]:
    """Send the alerts an earlier run could not deliver."""
    done = []
    for ch in channels(cfg):
        waiting = state.unsent_alerts(ch)
        if not waiting:
            continue
        text = "# Vigil: alerts that could not be sent earlier\n\n" + "\n\n".join(
            "\n".join(x for x in (f.title, f.detail, f.url) if x) for f in waiting)
        try:
            _send(ch, text, cfg, waiting, org)
        except Exception as exc:
            print(f"⚠️ {ch}: still not reachable ({type(exc).__name__}).", file=sys.stderr)
            continue
        state.alerts_sent(ch, [f.fingerprint for f in waiting])
        done.append(ch)
    return done


def _send(channel: str, text: str, cfg: NotifyConfig, findings: list[Finding] | None,
          org: str) -> None:
    if channel == "telegram":
        send_alert(cfg.telegram_bot_token, cfg.telegram_chat_id, text, findings, org=org,
                   tech=bool(cfg.tech_chat_id), tech_name=cfg.tech_name)
    else:
        _send_email(text, cfg)


def _subject(text: str) -> str:
    """Use the report's first heading line as the subject."""
    for line in text.splitlines():
        line = line.strip().lstrip("# ").strip()
        if line:
            return line
    return "Vigil report"


def _send_email(text: str, cfg: NotifyConfig) -> None:
    msg = EmailMessage()
    msg["Subject"] = _subject(text)
    msg["From"] = cfg.email_from
    msg["To"] = ", ".join(cfg.email_recipients)
    msg.set_content(text)
    with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=30) as server:
        if cfg.smtp_starttls:
            server.starttls()
        if cfg.smtp_user:
            server.login(cfg.smtp_user, cfg.smtp_password)
        server.send_message(msg, to_addrs=cfg.email_recipients)

"""Deliver the report: always to stdout, optionally to a file, Telegram and email."""

from __future__ import annotations

import smtplib
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path

from .config import NotifyConfig
from .models import Finding
from .telegram import send_alert


def deliver(text: str, cfg: NotifyConfig, has_news: bool,
            findings: list[Finding] | None = None, org: str = "") -> list[str]:
    """Deliver a report. `findings` (the new, open ones) get triage buttons on Telegram."""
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
        done += push(text, cfg, findings, org=org)
    return done


def push(text: str, cfg: NotifyConfig, findings: list[Finding] | None = None,
         org: str = "") -> list[str]:
    """Telegram (with triage buttons) and email, when configured. No stdout, no file."""
    done = []
    if cfg.telegram_bot_token and cfg.telegram_chat_id:
        send_alert(cfg.telegram_bot_token, cfg.telegram_chat_id, text, findings, org=org,
                   tech=bool(cfg.tech_chat_id), tech_name=cfg.tech_name)
        done.append("telegram")
    if cfg.email_enabled:
        _send_email(text, cfg)
        done.append("email")
    return done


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

"""Secret patterns and redaction. A secret value never leaves this module in clear.

Provider patterns are adapted from gitleaks (https://github.com/gitleaks/gitleaks,
MIT License, Copyright (c) 2019 Zachary Rice) and simplified. Every output path
(Markdown, JSON, SARIF, Telegram, audit log) shows only the provider, the first 4
characters and the length: `sk_l…(107 chars)`; `scrub()` is applied to every
rendered output as a last line of defence.
"""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class SecretPattern:
    name: str            # short id, e.g. "stripe-live"
    provider: str        # human name
    regex: re.Pattern
    live: bool = True    # False for test-mode keys (lower urgency)
    group: int = 0       # regex group holding the secret
    needles: tuple[str, ...] = ()   # cheap substring prefilter: skip the regex if none occurs


_NEEDLES = {
    "stripe-live": ("_live_",), "stripe-test": ("_test_",), "stripe-webhook": ("whsec_",),
    "aws-access-key": ("AKIA", "ASIA", "ABIA", "ACCA"),
    "github-pat": ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
    "slack": ("xox",), "anthropic": ("sk-ant-",), "openrouter": ("sk-or-v1-",),
    "openai": ("sk-",), "private-key": ("PRIVATE KEY",), "sendgrid": ("SG.",),
    "resend": ("re_",), "twilio": ("SK",), "mailgun": ("key-",),
    "postmark": ("ostmark", "OSTMARK"), "telegram-bot": (":AA",),
    "google-service-account": ("service_account",), "database-url": ("://",),
}


def _p(name, provider, rx, live=True, group=0, flags=0):
    return SecretPattern(name, provider, re.compile(rx, flags), live, group,
                         _NEEDLES.get(name, ()))


PATTERNS: list[SecretPattern] = [
    _p("stripe-live", "Stripe secret key (live)", r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,247}\b"),
    _p("stripe-test", "Stripe secret key (test mode)", r"\b(?:sk|rk)_test_[0-9A-Za-z]{20,247}\b",
       live=False),
    _p("stripe-webhook", "Stripe webhook signing secret", r"\bwhsec_[0-9A-Za-z+/=]{24,}\b"),
    _p("aws-access-key", "AWS access key id", r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
    _p("github-pat", "GitHub token",
       r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36}\b|\bgithub_pat_[0-9A-Za-z_]{60,90}\b"),
    _p("slack", "Slack token", r"\bxox[baprs]-[0-9A-Za-z-]{10,72}\b"),
    _p("anthropic", "Anthropic API key", r"\bsk-ant-(?:api03|admin01)-[0-9A-Za-z_-]{80,}\b"),
    _p("openrouter", "OpenRouter API key", r"\bsk-or-v1-[0-9a-f]{64}\b"),
    _p("openai", "OpenAI API key",
       r"\bsk-(?:proj|svcacct|admin)-[0-9A-Za-z_-]{40,}\b|\bsk-[0-9A-Za-z]{20}T3BlbkFJ[0-9A-Za-z]{20}\b"),
    _p("private-key", "Private key (PEM)",
       r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"
       r"(?:\s|\\n|\\r)+[A-Za-z0-9+/=]{40}"),
    _p("sendgrid", "SendGrid API key", r"\bSG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}\b"),
    _p("resend", "Resend API key", r"\bre_[0-9A-Za-z]{8,}_[0-9A-Za-z]{16,}\b"),
    _p("twilio", "Twilio API key", r"\bSK[0-9a-f]{32}\b"),
    _p("mailgun", "Mailgun API key", r"\bkey-[0-9a-z]{32}\b"),
    _p("postmark", "Postmark server token",
       r"(?i)postmark[\w.\-]{0,20}['\"]?\s*[:=]\s*['\"]([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})['\"]",
       group=1),
    _p("telegram-bot", "Telegram bot token", r"\b[0-9]{8,10}:AA[0-9A-Za-z_-]{33}\b"),
    _p("google-service-account", "Google service account key",
       r"\"type\"\s*:\s*\"service_account\"[\s\S]{0,3000}?\"private_key\"\s*:\s*\"-----BEGIN"),
    _p("database-url", "Database URL with password",
       r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?)://"
       r"[^\s:/@'\"`]+:([^\s@/'\"`]{6,})@[^\s'\"`]+", group=1),
]

# A JWT; checked separately: only the Supabase service_role one is a secret.
JWT = re.compile(r"\beyJ[0-9A-Za-z_-]{10,}\.eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}\b")

_PLACEHOLDER = re.compile(
    r"(?i)(x{4,}|\.\.\.|<[^>]*>|\$\{|\{\{|your[_-]?|example|placeholder|changeme|replace|"
    r"dummy|redacted|fake|sample|test[_-]?key|0{8,}|1234567|abcdef|password@|:password)")


def jwt_role(token: str) -> str | None:
    """The `role` claim of a JWT payload (no signature check: this only classifies)."""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload.encode()))
    except (ValueError, IndexError, UnicodeDecodeError):
        return None
    return data.get("role") if isinstance(data, dict) else None


def is_placeholder(value: str) -> bool:
    if _PLACEHOLDER.search(value):
        return True
    core = re.sub(r"^[a-z]+[_-](live|test)?[_-]?", "", value)
    return len(set(core)) <= 3


def redacted(value: str) -> str:
    """`sk_l…(107 chars)`: first 4 characters and the length, never more."""
    value = value or ""
    return f"{value[:4]}…({len(value)} chars)"


@dataclass(frozen=True)
class SecretHit:
    pattern: SecretPattern | None
    provider: str
    start: int
    end: int
    value: str
    live: bool

    @property
    def safe(self) -> str:
        return f"{self.provider}: {redacted(self.value)}"


def find_secrets(text: str) -> list[SecretHit]:
    hits: list[SecretHit] = []
    for p in PATTERNS:
        if p.needles and not any(n in text for n in p.needles):
            continue
        for m in p.regex.finditer(text):
            value = m.group(p.group) if p.group else m.group(0)
            if p.name == "private-key":
                value = m.group(0)
            elif p.name == "database-url":
                if is_placeholder(value) or value.lower() in (
                        "postgres", "password", "pass", "secret", "root", "admin"):
                    continue
            elif p.name != "google-service-account" and is_placeholder(value):
                continue
            hits.append(SecretHit(p, p.provider, m.start(), m.end(), value, p.live))
    for m in (JWT.finditer(text) if "eyJ" in text else ()):
        if jwt_role(m.group(0)) == "service_role":
            hits.append(SecretHit(None, "Supabase service_role key (JWT)", m.start(), m.end(),
                                  m.group(0), True))
    hits.sort(key=lambda h: h.start)
    return hits


def scrub(text: str) -> str:
    """Replace anything that looks like a secret with its redacted form."""
    if not text:
        return text
    hits = find_secrets(text)
    if not hits:
        return text
    out, pos = [], 0
    for h in hits:
        if h.start < pos:
            continue
        out.append(text[pos:h.start])
        out.append(redacted(text[h.start:h.end]))
        pos = h.end
    out.append(text[pos:])
    return "".join(out)

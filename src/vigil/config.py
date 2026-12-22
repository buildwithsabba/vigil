"""Load vigil.yaml: what the organisation declares it owns and runs."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class Product:
    vendor: str
    product: str
    # Optional: the version you run ("159.0.8154.112"), or "auto" to read it from this
    # machine. Empty = unknown, and every KEV match is reported as before.
    version: str = ""


@dataclass
class NotifyConfig:
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    # "Send to tech": the chat of the person who fixes things for you (for Setup
    # customers, whoever installed Vigil). Unset = no Send to tech button.
    tech_chat_id: str = ""
    tech_name: str = "your tech"
    org_contact_name: str = ""   # who to name as the sender when Telegram gives no name
    report_dir: str = ""
    # Email (SMTP). Active when smtp_host, email_from and email_to are all set.
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_starttls: bool = True
    email_from: str = ""
    email_to: str = ""        # one address, or several separated by commas

    @property
    def email_enabled(self) -> bool:
        return bool(self.smtp_host and self.email_from and self.email_to)

    @property
    def email_recipients(self) -> list[str]:
        return [a.strip() for a in self.email_to.split(",") if a.strip()]


@dataclass
class PrioritizeConfig:
    """LLM-assisted prioritisation (Phase 3). Off unless an API key is given."""
    enabled: bool = False
    api_key: str = ""
    model: str = "claude-sonnet-5-5"
    top_n: int = 5


@dataclass
class CodeCheckConfig:
    """`code_check:` in vigil.yaml. Empty `paths` = `vigil watch` does not run code-check."""
    paths: list[str] = field(default_factory=list)
    name: str = ""
    min_confidence: str = "medium"
    exclude: list[str] = field(default_factory=list)
    auth_helpers: list[str] = field(default_factory=list)
    webhook_verifiers: list[str] = field(default_factory=list)


@dataclass
class HeartbeatConfig:
    """`heartbeat:` in vigil.yaml: how Vigil shows it is still working."""
    every_days: int = 7        # a "still working" message every N days (0 = never)
    expect_hours: int = 24     # how often `vigil watch` is scheduled, to notice missed runs
    ping_url: str = ""         # outside monitor to ping after each run (e.g. healthchecks.io)


@dataclass
class Config:
    organization: str
    domains: list[str]
    products: list[Product] = field(default_factory=list)
    keywords: list[str] = field(default_factory=list)   # brand words for lookalike detection
    epss_threshold: float = 0.1
    # Only report KEV entries CISA added in the last N days (0 = no limit). Vigil does not
    # know which version you run, so without a limit every historical match is reported.
    kev_max_age_days: int = 0
    hibp_api_key: str = ""
    # Phase 3: active exposure scanning (nuclei). Off by default; sending probe
    # traffic to a host, even your own, is an explicit choice.
    active_scan: bool = False
    notify: NotifyConfig = field(default_factory=NotifyConfig)
    prioritize: PrioritizeConfig = field(default_factory=PrioritizeConfig)
    state_dir: Path = Path(".vigil")
    code_check: CodeCheckConfig = field(default_factory=CodeCheckConfig)
    heartbeat: HeartbeatConfig = field(default_factory=HeartbeatConfig)


def _env(value: str, fallback: dict[str, str] | None = None) -> str:
    """Allow `${VAR}` in yaml so secrets stay out of the file.

    The process environment wins; `fallback` (the `.env` next to the config) fills
    in variables the environment does not set.
    """
    if isinstance(value, str) and value.startswith("${") and value.endswith("}"):
        name = value[2:-1]
        if name in os.environ:
            return os.environ[name]
        return (fallback or {}).get(name, "")
    return value or ""


def read_dotenv(path: str | Path) -> dict[str, str]:
    """Parse a simple `.env` file (KEY=VALUE lines, `#` comments, optional quotes).

    Only used to resolve `${VAR}` references; nothing is put into os.environ.
    """
    out: dict[str, str] = {}
    try:
        text = Path(path).read_text()
    except (OSError, UnicodeDecodeError):
        return out
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        if key.startswith("export "):
            key = key[len("export "):].strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        if key:
            out[key] = val
    return out


def heartbeat_config(raw, env) -> HeartbeatConfig:
    raw = raw or {}
    if not isinstance(raw, dict):
        raise ValueError("heartbeat must be a mapping")
    hours = _non_negative_int(raw.get("expect_hours", 24), "heartbeat.expect_hours", "hours")
    url = str(env(raw.get("ping_url", "")) or "").strip()
    if url and not url.startswith("https://"):
        raise ValueError("heartbeat.ping_url must start with https://")
    return HeartbeatConfig(
        every_days=_non_negative_int(raw.get("every_days", 7), "heartbeat.every_days"),
        expect_hours=hours or 24, ping_url=url)


def _non_negative_int(value, name: str, unit: str = "days") -> int:
    try:
        n = int(value or 0)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be a whole number of {unit}, got {value!r}") from None
    if n < 0:
        raise ValueError(f"{name} must be 0 (no limit) or a positive number of days, got {n}")
    return n


def _product(raw) -> Product:
    if not isinstance(raw, dict) or not raw.get("vendor") or not raw.get("product"):
        raise ValueError(f"each entry under `products` needs a vendor and a product, got {raw!r}")
    version = raw.get("version")
    if version is None or version == "":
        version = ""
    elif isinstance(version, bool) or not isinstance(version, (str, int, float)):
        raise ValueError(f"products: version must be a version string or `auto`, got {version!r}")
    else:
        # YAML reads 14.4 as a number; quote versions like "14.10" to keep the trailing zero.
        version = str(version).strip()
        if version.lower() == "auto":
            version = "auto"
    return Product(str(raw["vendor"]).lower(), str(raw["product"]).lower(), version)


def _str_list(value, name: str) -> list[str]:
    if value is None or value == "":
        return []
    if isinstance(value, str):
        return [value]
    if not isinstance(value, list) or not all(isinstance(v, (str, int)) for v in value):
        raise ValueError(f"{name} must be a list of strings, got {value!r}")
    return [str(v) for v in value]


def notify_config(notify: dict, env) -> NotifyConfig:
    return NotifyConfig(
        telegram_bot_token=env(notify.get("telegram_bot_token", "")),
        telegram_chat_id=env(notify.get("telegram_chat_id", "")),
        tech_chat_id=str(env(notify.get("tech_chat_id", "")) or "").strip(),
        tech_name=str(env(notify.get("tech_name", "")) or "").strip() or "your tech",
        org_contact_name=str(env(notify.get("org_contact_name", "")) or "").strip(),
        report_dir=notify.get("report_dir", ""),
        smtp_host=notify.get("smtp_host", ""),
        smtp_port=int(notify.get("smtp_port", 587)),
        smtp_user=env(notify.get("smtp_user", "")),
        smtp_password=env(notify.get("smtp_password", "")),
        smtp_starttls=bool(notify.get("smtp_starttls", True)),
        email_from=notify.get("email_from", ""),
        email_to=notify.get("email_to", ""),
    )


@dataclass
class CodeCheckSettings:
    """What `vigil code-check` needs from vigil.yaml; domains are not required for it."""
    code_check: CodeCheckConfig
    notify: NotifyConfig
    state_dir: Path
    organization: str = ""
    found: bool = False          # a config file was read


def load_code_check(path: str | Path) -> CodeCheckSettings:
    p = Path(path)
    state_dir = Path(os.environ.get("VIGIL_STATE_DIR", ".vigil"))
    if not p.exists():
        return CodeCheckSettings(CodeCheckConfig(), NotifyConfig(), state_dir)
    raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    dotenv = read_dotenv(p.parent / ".env")

    def env(value: str) -> str:
        return _env(value, dotenv)

    return CodeCheckSettings(
        code_check=code_check_config(raw.get("code_check")),
        notify=notify_config(raw.get("notify", {}) or {}, env),
        state_dir=Path(os.environ.get("VIGIL_STATE_DIR", raw.get("state_dir", ".vigil"))),
        organization=str(raw.get("organization", "") or ""), found=True)


def code_check_config(raw: dict | None) -> CodeCheckConfig:
    """Parse the `code_check:` block (also used without a full config)."""
    raw = raw or {}
    if not isinstance(raw, dict):
        raise ValueError("code_check must be a mapping")
    conf = str(raw.get("min_confidence", "medium")).lower()
    if conf not in ("low", "medium", "high"):
        raise ValueError(f"code_check.min_confidence must be low, medium or high, got {conf!r}")
    return CodeCheckConfig(
        paths=[os.path.expanduser(p) for p in _str_list(raw.get("paths"), "code_check.paths")],
        name=str(raw.get("name", "") or ""),
        min_confidence=conf,
        exclude=_str_list(raw.get("exclude"), "code_check.exclude"),
        auth_helpers=_str_list(raw.get("auth_helpers"), "code_check.auth_helpers"),
        webhook_verifiers=_str_list(raw.get("webhook_verifiers"), "code_check.webhook_verifiers"),
    )


def load(path: str | Path) -> Config:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    # `vigil telegram-setup` (and people) keep secrets in a .env next to the config.
    dotenv = read_dotenv(Path(path).parent / ".env")

    def env(value: str) -> str:
        return _env(value, dotenv)

    domains = [d.strip().lower().rstrip(".") for d in raw.get("domains", []) if d]
    if not domains:
        raise ValueError("vigil.yaml must list at least one domain under `domains`")
    notify = raw.get("notify", {}) or {}
    prio = raw.get("prioritize", {}) or {}
    prio_key = env(prio.get("api_key", "${ANTHROPIC_API_KEY}"))
    return Config(
        organization=raw.get("organization", "my-org"),
        domains=domains,
        products=[_product(p) for p in raw.get("products", []) or []],
        keywords=[k.lower() for k in raw.get("keywords", [])]
        or [d.split(".")[0] for d in domains],
        epss_threshold=float(raw.get("epss_threshold", 0.1)),
        kev_max_age_days=_non_negative_int(raw.get("kev_max_age_days", 0), "kev_max_age_days"),
        hibp_api_key=env(raw.get("hibp_api_key", "")),
        active_scan=bool(raw.get("active_scan", False)),
        notify=notify_config(notify, env),
        prioritize=PrioritizeConfig(
            # Enabled when a key is present, unless explicitly turned off.
            enabled=bool(prio.get("enabled", bool(prio_key))),
            api_key=prio_key,
            model=prio.get("model", "claude-sonnet-5-5"),
            top_n=int(prio.get("top_n", 5)),
        ),
        state_dir=Path(os.environ.get("VIGIL_STATE_DIR", raw.get("state_dir", ".vigil"))),
        code_check=code_check_config(raw.get("code_check")),
        heartbeat=heartbeat_config(raw.get("heartbeat"), env),
    )

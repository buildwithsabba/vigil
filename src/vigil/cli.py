"""Command line: `vigil init | scope | watch | scan | code-check | findings | telegram-setup |
telegram-listen | audit`."""

from __future__ import annotations

import os
import time
from pathlib import Path

import typer

from . import config as cfgmod
from . import health
from .notify import deliver, resend
from .report import markdown
from .runner import run
from .scope import ScopeGuard
from .sources import all_sources
from .state import State

app = typer.Typer(help="Vigil: early warning for an attack surface you have proven you own.",
                  no_args_is_help=True)
scope_app = typer.Typer(help="Prove you own the domains before anything runs.")
app.add_typer(scope_app, name="scope")
sensor_app = typer.Typer(help="Deception sensor: decoy endpoints and canary tokens.")
app.add_typer(sensor_app, name="sensor")
findings_app = typer.Typer(
    help="List findings and triage them: resolve, ignore (not relevant) or reopen.",
    invoke_without_command=True)
app.add_typer(findings_app, name="findings")
from .codecheck.cli import app as code_check_app  # noqa: E402

app.add_typer(code_check_app, name="code-check")

ConfigOpt = typer.Option("vigil.yaml", "--config", "-c", envvar="VIGIL_CONFIG")

EXAMPLE = """\
organization: my-company
domains:
  - example.com
# Software you run, matched against CISA KEV (actively exploited CVEs)
products:
  - {vendor: microsoft, product: exchange server}
  - {vendor: fortinet, product: fortios}
keywords: []            # brand words for lookalike domains; default = domain names
# Every KEV match is at least HIGH; one with EPSS >= this is raised to CRITICAL.
epss_threshold: 0.1
hibp_api_key: ${HIBP_API_KEY}

# Phase 3: active exposure scanning with nuclei. Off by default; when true,
# `vigil scan` probes your in-scope hosts. `vigil scan --active` turns it on once.
active_scan: false

# Phase 3: LLM-assisted prioritisation. Enabled automatically when a key is set.
prioritize:
  api_key: ${ANTHROPIC_API_KEY}
  model: claude-sonnet-5-5   # or claude-haiku-5-5 (cheaper), claude-opus-5-5 (strongest)
  top_n: 5

notify:
  report_dir: reports
  telegram_bot_token: ${TELEGRAM_BOT_TOKEN}
  telegram_chat_id: ${TELEGRAM_CHAT_ID}
  # "🆘 Send to tech" button: the chat of whoever fixes things for you. Set it with
  # `vigil telegram-setup --tech`; empty = no button.
  tech_chat_id: ${TELEGRAM_TECH_CHAT_ID}
  tech_name: your tech
  # Email alerts (sent only when a run finds something new). Fill all three of
  # smtp_host / email_from / email_to to enable. For Gmail: smtp.gmail.com:587
  # with an App Password in SMTP_PASSWORD.
  smtp_host: ""
  smtp_port: 587
  smtp_user: ${SMTP_USER}
  smtp_password: ${SMTP_PASSWORD}
  email_from: ""
  email_to: ""

# Vigil tells you it is still working, and when a check stops working. The message goes to
# the same channels as the alerts.
heartbeat:
  every_days: 7              # "still working" message; 0 = never
  expect_hours: 24           # how often you schedule `vigil watch`
  # Pinged after each run, so an outside monitor can warn you when this machine is off
  # (any "dead man's switch" service, e.g. healthchecks.io). Nothing else is sent.
  ping_url: ""

# Optional: check your own code (offline) on every `vigil watch`, and alert on new
# findings. Empty paths = off. `vigil code-check PATH` works without this block.
# code_check:
#   paths: [~/code/my-app]
#   min_confidence: medium     # high | medium | low
#   exclude: []                # extra paths to skip (gitignore-style)
#   auth_helpers: []           # your own auth functions, e.g. requireUser
#   webhook_verifiers: []      # your own webhook signature checks
"""


def _load(path: str):
    if not Path(path).is_file():
        typer.echo(f"❌ {path} not found. Run `vigil init` first, or pass the file with -c.\n"
                   "To check your own code you do not need it: `vigil code-check .`", err=True)
        raise typer.Exit(2)
    c = cfgmod.load(path)
    return c, State(c.state_dir)


@app.command()
def init(path: str = ConfigOpt):
    """Write an example vigil.yaml."""
    p = Path(path)
    if p.exists():
        typer.echo(f"{p} already exists; leaving it alone.")
        raise typer.Exit(1)
    p.write_text(EXAMPLE, encoding="utf-8")
    typer.echo(f"Wrote {p}. Put your domains in it, then run `vigil scope show`.")


@scope_app.command("show")
def scope_show(path: str = ConfigOpt):
    """Print the proof each domain needs, and its status."""
    c, s = _load(path)
    g = ScopeGuard(c.domains, s)
    for d in c.domains:
        status = "✅ verified" if g.is_verified(d) else "❌ not verified"
        typer.echo(f"{status}  {g.instructions(d)}\n")


@scope_app.command("verify")
def scope_verify(path: str = ConfigOpt):
    """Check the proof for every declared domain now."""
    c, s = _load(path)
    g = ScopeGuard(c.domains, s)
    ok = True
    for d in c.domains:
        m = g.verify(d)
        typer.echo(f"{'✅' if m else '❌'} {d}" + (f"  ({m})" if m else ""))
        ok &= bool(m)
    raise typer.Exit(0 if ok else 1)


@app.command()
def sources(path: str = ConfigOpt):
    """List the early-warning sources."""
    for src in all_sources():
        typer.echo(f"{src.name:16} {src.description}")


@app.command()
def watch(
    path: str = ConfigOpt,
    every: int = typer.Option(0, help="Repeat every N hours (0 = run once). Used in Docker."),
):
    """Run every source on the verified domains and report what is new."""
    while True:
        c, s = _load(path)
        code = _watch_once(c, s, every)
        s.db.close()
        if every <= 0:
            raise typer.Exit(code)
        time.sleep(every * 3600)


def _watch_once(c, s, every: int = 0) -> int:
    """One run. A crash is reported like any other failing check instead of ending in silence."""
    checked: set[str] = set()
    problems: dict[str, str] = {}
    skipped: list[str] = []
    try:
        resend(c.notify, s, org=c.organization)
        r = run(c, s)
        checked |= set(r.checked) | {f"domain {d}" for d in r.domains}
        problems.update(r.errors)
        problems.update({f"domain {d}": "ownership proof not found (vigil scope show)"
                         for d in c.domains if d not in r.domains})
        skipped = r.skipped
        code = 0 if r.domains else 2
        deliver(markdown(c.organization, r), c.notify, has_news=bool(r.new), findings=r.new,
                org=c.organization, state=s)
        if c.code_check.paths:
            from .codecheck.cli import watch_code_check
            ok, bad = watch_code_check(c, s)
            checked |= ok
            problems.update(bad)
    except Exception as exc:
        typer.echo(f"❌ watch failed: {type(exc).__name__}: {exc}", err=True)
        problems["watch"] = f"{type(exc).__name__}: {exc}"
        code = 1
    health.after_run(c, s, checked=checked, problems=problems, skipped=skipped, every=every)
    return code


@app.command()
def scan(
    path: str = ConfigOpt,
    active: bool = typer.Option(
        False, "--active",
        help="Turn on active exposure scanning (nuclei) for this run, even if "
             "active_scan is off in the config. Only in-scope hosts are probed."),
):
    """Phase 3: discover subdomains in scope, assess exposure, and prioritise."""
    from .report import scan_markdown
    from .scan import scan as run_scan

    c, s = _load(path)
    if active:
        c.active_scan = True
    r = run_scan(c, s)
    deliver(scan_markdown(c.organization, r), c.notify, has_news=bool(r.new), findings=r.new,
                org=c.organization, state=s)
    s.db.close()
    raise typer.Exit(0 if r.domains else 2)


canary_app = typer.Typer(help="Mint and list canary tokens (honeytokens).")
sensor_app.add_typer(canary_app, name="canary")


@sensor_app.command("run")
def sensor_run(
    path: str = ConfigOpt,
    host: str = typer.Option("127.0.0.1", help="Address to bind. Use 0.0.0.0 to expose it."),
    port: int = typer.Option(8080, help="Port for the decoy server."),
):
    """Run the deception honeypot: decoy endpoints that record and classify who hits them.

    Any interaction is reconnaissance or an attack (nothing legitimate links here).
    Suspicious sources become `deception` findings and are added to a staged
    blocklist; alerts fire on the normal notify channels. Vigil never blocks itself.
    """
    from .sensor.honeypot import run as run_honeypot
    from .sensor.sink import SensorSink
    from .state import State

    c, s = _load(path)
    s.db.close()                     # the sensor needs a thread-safe connection
    s = State(c.state_dir, threadsafe=True)
    sink = SensorSink(s, c, c.state_dir)
    typer.echo(f"Vigil sensor listening on {host}:{port} (decoys only). Ctrl-C to stop.")
    if host == "0.0.0.0":
        typer.echo("⚠️  Exposed on all interfaces: only do this on a host meant to be a sensor.")
    try:
        run_honeypot(host, port, sink)
    except KeyboardInterrupt:
        typer.echo("\nStopped.")


@sensor_app.command("blocklist")
def sensor_blocklist(path: str = ConfigOpt):
    """Print the staged blocklist of offender IPs (for you to apply at your firewall/CDN)."""
    c, _ = _load(path)
    bl = c.state_dir / "blocklist.txt"
    if bl.exists() and bl.read_text().strip():
        typer.echo(bl.read_text().rstrip())
    else:
        typer.echo("No offenders recorded yet.")


@canary_app.command("mint")
def canary_mint(label: str, path: str = ConfigOpt):
    """Mint a canary token to plant somewhere only an intruder would look."""
    from .sensor.canary import CanaryStore

    c, _ = _load(path)
    rec = CanaryStore(c.state_dir / "canaries.json").mint(label)
    typer.echo(f"Canary '{label}' minted.")
    typer.echo(f"  token: {rec['token']}")
    typer.echo(f"  plant one of these where an intruder would find it:")
    typer.echo(f"    URL path served by the sensor: {rec['url_path']}")
    typer.echo(f"    or the raw token string in a file/config/document")
    typer.echo("If it is ever used, you get a CRITICAL 'canary triggered' alert.")


@canary_app.command("list")
def canary_list(path: str = ConfigOpt):
    """List minted canary tokens."""
    from .sensor.canary import CanaryStore

    c, _ = _load(path)
    rows = CanaryStore(c.state_dir / "canaries.json").all()
    if not rows:
        typer.echo("No canaries minted yet.")
        return
    for r in rows:
        typer.echo(f"{r.get('created_at', '?')}  {r.get('label', '?'):20} /canary/{r.get('id')}")


def _state_for(path: str) -> State:
    """State from the config's state dir, or $VIGIL_STATE_DIR when there is no config."""
    if Path(path).exists():
        return State(cfgmod.load(path).state_dir)
    return State(Path(os.environ.get("VIGIL_STATE_DIR", ".vigil")))


@findings_app.callback()
def findings_list(
    ctx: typer.Context,
    path: str = ConfigOpt,
    status: str = typer.Option("open", "--status", "-s",
                               help="open, escalated (sent to your tech), resolved, "
                                    "ignored or all."),
):
    """List findings with their id (short fingerprint), urgency, severity and status."""
    if ctx.invoked_subcommand is not None:
        return
    from .models import Severity
    from .state import STATUSES, row_to_finding, short_fp
    from .urgency import bar, level

    if status not in (*STATUSES, "all"):
        typer.echo(f"--status must be one of {', '.join(STATUSES)} or all", err=True)
        raise typer.Exit(2)
    s = _state_for(path)
    rows = s.list_findings(status)
    if not rows:
        typer.echo(f"No {'' if status == 'all' else status + ' '}findings.")
        return
    for r in rows:
        sev = Severity(int(r["severity"])).label
        typer.echo(f"{short_fp(r['fingerprint'])}  {bar(level(row_to_finding(r)))}  "
                   f"{sev:8} {r['status']:9}  {r['title']}")


def _set_status(prefix: str, status: str, note: str, path: str) -> None:
    from .state import AmbiguousFingerprint, FindingNotFound, short_fp

    s = _state_for(path)
    try:
        row = s.set_status(prefix, status, note=note, via="cli")
    except (ValueError, FindingNotFound, AmbiguousFingerprint) as exc:
        typer.echo(f"❌ {exc}", err=True)
        raise typer.Exit(1)
    typer.echo(f"{short_fp(row['fingerprint'])} is now {status}: {row['title']}")


NoteOpt = typer.Option("", "--note", "-n", help="Why (kept in the state and the audit log).")
FpArg = typer.Argument(..., help="Finding id: the fingerprint or a unique prefix (6+ chars).")


@findings_app.command("resolve")
def findings_resolve(fingerprint: str = FpArg, note: str = NoteOpt, path: str = ConfigOpt):
    """Mark a finding as resolved (you fixed it)."""
    _set_status(fingerprint, "resolved", note, path)


@findings_app.command("ignore")
def findings_ignore(fingerprint: str = FpArg, note: str = NoteOpt, path: str = ConfigOpt):
    """Mark a finding as not relevant (it does not concern you)."""
    _set_status(fingerprint, "ignored", note, path)


@findings_app.command("reopen")
def findings_reopen(fingerprint: str = FpArg, note: str = NoteOpt, path: str = ConfigOpt):
    """Put a resolved or ignored finding back to open."""
    _set_status(fingerprint, "open", note, path)


@app.command("telegram-listen")
def telegram_listen(path: str = ConfigOpt):
    """Listen for taps on the Telegram alert buttons and apply them (runs until stopped).

    Owner taps are acted on only from the configured telegram_chat_id, tech taps only
    from notify.tech_chat_id. A tap can change a finding's status, send the finding to
    the tech chat ("Send to tech") and tell the owner what the tech did; nothing else.
    `/open` in the owner chat lists open findings.
    """
    import logging

    from .telegram import Listener

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    # httpx logs every request URL at INFO, and Telegram URLs contain the bot token.
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    c, s = _load(path)
    n = c.notify
    if not (n.telegram_bot_token and n.telegram_chat_id):
        typer.echo("Set notify.telegram_bot_token and notify.telegram_chat_id first.", err=True)
        raise typer.Exit(2)
    org = c.organization if c.organization and c.organization != "my-org" \
        else ", ".join(c.domains[:2])
    listener = Listener(n.telegram_bot_token, n.telegram_chat_id, s,
                        c.state_dir / "telegram.offset", tech_chat_id=n.tech_chat_id,
                        tech_name=n.tech_name, org=org, org_contact_name=n.org_contact_name)
    typer.echo("Listening for Telegram triage buttons. Ctrl-C to stop.")
    typer.echo(f"Send to tech: {'on, to ' + n.tech_name if n.tech_chat_id else 'off'} "
               "(vigil telegram-setup --tech).")
    try:
        listener.run_forever(each_poll=health.Overdue(c, s))
    except KeyboardInterrupt:
        typer.echo("\nStopped.")


@app.command("telegram-setup")
def telegram_setup(
    path: str = ConfigOpt,
    env_file: str = typer.Option(
        "", "--env-file", help="Where to save the token and chat id. Default: .env next to the config."),
    no_test: bool = typer.Option(False, "--no-test", help="Do not send the test message."),
    any_chat: bool = typer.Option(
        False, "--any-chat",
        help="Fallback: instead of the one-time link, pick from the chats that wrote to the bot."),
    wait: int = typer.Option(120, "--wait", help="Seconds to wait for you to press Start."),
    tech: bool = typer.Option(
        False, "--tech",
        help="Connect your tech's chat instead (they receive 'Send to tech' requests). "
             "Saved as TELEGRAM_TECH_CHAT_ID."),
):
    """Connect Telegram in about two minutes: check the bot token, find the chat, save both.

    The token is read hidden (or from $TELEGRAM_BOT_TOKEN) and never printed. Only the
    chat that opens the one-time link printed here is connected. With --tech, the
    chat that opens the link becomes the tech chat for the "Send to tech" button.
    """
    from . import telegram_setup as ts

    cfg_path = Path(path)
    env_path = Path(env_file) if env_file else cfg_path.parent / ".env"

    if tech:
        typer.echo("Connect your tech to Vigil on Telegram\n")
        typer.echo("Your tech gets the alerts you send with 🆘 Send to tech. It uses the same "
                   "bot as your alerts: if you have not set that up, run "
                   "`vigil telegram-setup` first.\n")
    else:
        typer.echo("Connect Vigil to Telegram\n")
        typer.echo("1. In Telegram, open @BotFather and send /newbot.")
        typer.echo("2. Pick a name and a username for the bot (the username ends in 'bot').")
        typer.echo("3. BotFather replies with a token like 123456789:AA... Copy it.\n")

    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    if token:
        typer.echo("Using the bot token from $TELEGRAM_BOT_TOKEN.")
    else:
        saved = cfgmod.read_dotenv(env_path).get("TELEGRAM_BOT_TOKEN", "").strip()
        if saved and typer.confirm(f"{env_path} already has a bot token. Use it?", default=True):
            token = saved
        else:
            token = typer.prompt("Paste the bot token (hidden)", hide_input=True).strip()

    client = ts.make_client()
    try:
        try:
            me = ts.get_me(client, token)
        except ts.SetupError as exc:
            typer.echo(f"❌ {exc}", err=True)
            raise typer.Exit(1)
        bot = str(me["username"])
        typer.echo(f"✅ Token works: your bot is @{bot}.\n")

        if any_chat:
            typer.echo(f"Now open https://t.me/{bot} and press Start (or add the bot to your "
                       "group and send a message there).")
            code = None
        else:
            code = ts.new_code()
            private, group = ts.deep_links(bot, code)
            if tech:
                typer.echo("Send ONE of these links to your tech (or let them scan the QR "
                           "code). They open it on their own phone and press Start:")
                typer.echo(f"  • to the tech:              {private}")
                typer.echo(f"  • to the tech's team group: {group}")
            else:
                typer.echo("Open ONE of these links on the phone or computer where you use "
                           "Telegram:")
                typer.echo(f"  • alerts to you:        {private}")
                typer.echo(f"  • alerts to a group:    {group}")
            typer.echo("then press Start (for a group: pick the group and confirm).")
            qr = ts.qr_text(private)
            if qr:
                typer.echo("\nOr scan this with the phone (private chat):\n" + qr)
            typer.echo("The link works once, for this setup only.")
        typer.echo(f"\nWaiting up to {wait} seconds...")

        try:
            chats = ts.wait_for_chats(client, token, bot, code, wait=wait)
        except ts.SetupError as exc:
            typer.echo(f"❌ {exc}", err=True)
            raise typer.Exit(1)
        if not chats:
            hint = ("Did you press Start after opening the link? Run the command again for a "
                    "new link." if code else "Send a message to the bot, then run it again.")
            typer.echo(f"❌ No message reached the bot in {wait} seconds. {hint}", err=True)
            raise typer.Exit(1)
        if len(chats) == 1:
            chat = chats[0]
            what = "Send tech requests" if tech else "Send alerts"
            if code is None and not typer.confirm(
                    f"{what} to {ts.describe_chat(chat)}?", default=True):
                raise typer.Exit(1)
        else:
            typer.echo("These chats wrote to the bot:")
            for i, c in enumerate(chats, 1):
                typer.echo(f"  {i}. {ts.describe_chat(c)}")
            n = typer.prompt("Which one gets the alerts? Number", type=int)
            if not 1 <= n <= len(chats):
                typer.echo("❌ Not one of the numbers above.", err=True)
                raise typer.Exit(1)
            chat = chats[n - 1]
        chat_id = str(chat["id"])
        typer.echo(f"✅ Found {ts.describe_chat(chat)}.")

        if tech:
            ts.write_env(env_path, {"TELEGRAM_BOT_TOKEN": token,
                                    "TELEGRAM_TECH_CHAT_ID": chat_id})
            typer.echo(f"✅ Saved the tech chat id to {env_path} (readable only by you).")
            result = ts.ensure_yaml(cfg_path, ts.TECH_KEYS)
            if result == "updated":
                typer.echo(f"✅ {cfg_path} now reads it as ${{TELEGRAM_TECH_CHAT_ID}}.")
            elif result == "missing":
                typer.echo(f"ℹ️  No {cfg_path} yet: `vigil init` writes one that already "
                           "uses it.")
            elif result == "manual":
                typer.echo(f"⚠️  Could not edit {cfg_path} safely. Under `notify:` set\n"
                           "    tech_chat_id: ${TELEGRAM_TECH_CHAT_ID}")
        else:
            ts.write_env(env_path, {"TELEGRAM_BOT_TOKEN": token, "TELEGRAM_CHAT_ID": chat_id})
            typer.echo(f"✅ Saved the token and chat id to {env_path} (readable only by you).")
            result = ts.ensure_yaml(cfg_path)
            if result == "updated":
                typer.echo(f"✅ {cfg_path} now reads them as ${{TELEGRAM_BOT_TOKEN}} and "
                           "${TELEGRAM_CHAT_ID}.")
            elif result == "missing":
                typer.echo(f"ℹ️  No {cfg_path} yet: `vigil init` writes one that already "
                           "uses them.")
            elif result == "manual":
                typer.echo(f"⚠️  Could not edit {cfg_path} safely. Under `notify:` set\n"
                           "    telegram_bot_token: ${TELEGRAM_BOT_TOKEN}\n"
                           "    telegram_chat_id: ${TELEGRAM_CHAT_ID}")

        if not no_test:
            try:
                send = ts.send_tech_test if tech else ts.send_test
                send(client, token, chat_id, ts.scope_label(cfg_path))
                typer.echo("✅ Test message sent. Check Telegram.")
            except ts.SetupError as exc:
                typer.echo(f"⚠️  {exc}", err=True)
    finally:
        client.close()
    if tech:
        typer.echo("\nDone. Alerts now carry a 🆘 Send to tech button. Restart "
                   "`vigil telegram-listen` so it picks up the tech chat.")
    else:
        typer.echo("\nDone. Alerts arrive when a run finds something new. For the buttons "
                   "and /open, keep `vigil telegram-listen` running.")


@app.command()
def audit(path: str = ConfigOpt):
    """Check that the audit log has not been edited."""
    if Path(path).exists():
        _, s = _load(path)
    else:
        # The audit log lives in the state dir, which we can find without a config.
        s = State(Path(os.environ.get("VIGIL_STATE_DIR", ".vigil")))
    ok = s.verify_audit()
    typer.echo("✅ audit log intact" if ok else "❌ audit log has been tampered with")
    raise typer.Exit(0 if ok else 1)


if __name__ == "__main__":
    app()

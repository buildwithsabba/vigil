"""`vigil code-check`: the command line. Offline unless a command says otherwise."""

from __future__ import annotations

from pathlib import Path

import typer
from typer.core import TyperGroup

from .. import config as cfgmod

FORMATS = ("md", "json", "sarif", "github")
FAIL_ON = ("none", "5", "4", "3", "2")


class _DefaultScan(TyperGroup):
    """`vigil code-check [PATH] ...` runs `scan`; `rules` and `update-db` are subcommands."""

    def parse_args(self, ctx, args):
        if not args or (args[0] not in self.commands and args[0] not in ("--help", "-h")):
            args = ["scan", *args]
        return super().parse_args(ctx, args)


app = typer.Typer(
    cls=_DefaultScan,
    help="Check your own code for common security mistakes (offline). "
         "`vigil code-check [PATH]` scans; see also `rules` and `update-db`.")

ConfigOpt = typer.Option("vigil.yaml", "--config", "-c", envvar="VIGIL_CONFIG",
                         help="vigil.yaml; optional, read for the code_check and notify blocks.")


def default_db(state_dir: Path) -> Path:
    return Path(state_dir) / "osv" / "osv.db"


def build_options(cc, *, min_confidence: str | None = None, rules: str = "",
                  staged: bool = False, changed: str = "", db: Path | None = None):
    from .engine import Options

    return Options(name=cc.name, min_confidence=min_confidence or cc.min_confidence,
                   exclude=list(cc.exclude), auth_helpers=list(cc.auth_helpers),
                   webhook_verifiers=list(cc.webhook_verifiers),
                   rules=[r.strip().upper() for r in rules.split(",") if r.strip()],
                   staged=staged, changed=changed, osv_db=db)


@app.command("scan")
def scan(
    path: str = typer.Argument(".", help="Directory to check (your own code, on disk)."),
    fmt: str = typer.Option("md", "--format", "-f", help="md, json, sarif or github (annotations)."),
    output: str = typer.Option("", "--output", "-o", help="Write the report to this file."),
    min_confidence: str = typer.Option("", "--min-confidence",
                                       help="high, medium (default) or low."),
    fail_on: str = typer.Option("none", "--fail-on",
                                help="Exit 1 if a finding is at or above this urgency "
                                     "(5, 4, 3, 2) or none."),
    baseline: str = typer.Option("", "--baseline",
                                 help="Baseline file (default .vigil/code-check-baseline.json "
                                      "in the checked directory)."),
    update_baseline: bool = typer.Option(False, "--update-baseline",
                                         help="Accept every current finding into the baseline."),
    new_only: bool = typer.Option(False, "--new-only", help="Only findings not in the baseline."),
    new_since: str = typer.Option("", "--new-since",
                                  help="Only findings that were not there at this git ref."),
    staged: bool = typer.Option(False, "--staged", help="Only files staged for commit."),
    changed: str = typer.Option("", "--changed", help="Only files changed since this git ref."),
    rules: str = typer.Option("", "--rules", help="Only these rule ids, comma separated."),
    notify: bool = typer.Option(False, "--notify",
                                help="Record findings in Vigil's state and send the new ones "
                                     "to Telegram/email (network)."),
    db: str = typer.Option("", "--db", help="Local OSV index (default: <state_dir>/osv/osv.db)."),
    cfg_path: str = ConfigOpt,
):
    """Check a directory for common security mistakes. Offline: no network calls."""
    from . import baseline as bl
    from .engine import check
    from .github import annotations
    from .output import NOTHING, markdown, to_json, to_sarif

    if fmt not in FORMATS:
        typer.echo(f"--format must be one of {', '.join(FORMATS)}", err=True)
        raise typer.Exit(2)
    if fail_on not in FAIL_ON:
        typer.echo("--fail-on must be 5, 4, 3, 2 or none", err=True)
        raise typer.Exit(2)
    if min_confidence and min_confidence not in ("low", "medium", "high"):
        typer.echo("--min-confidence must be low, medium or high", err=True)
        raise typer.Exit(2)
    root = Path(path).expanduser()
    if not root.is_dir():
        typer.echo(f"{path} is not a directory", err=True)
        raise typer.Exit(2)
    try:
        settings = cfgmod.load_code_check(cfg_path)
    except (ValueError, OSError) as exc:
        typer.echo(f"❌ {cfg_path}: {exc}", err=True)
        raise typer.Exit(2)
    db_path = Path(db) if db else default_db(settings.state_dir)
    opts = build_options(settings.code_check, min_confidence=min_confidence or None,
                         rules=rules, staged=staged, changed=changed, db=db_path)
    try:
        res = check(root, opts)
    except Exception as exc:          # a broken rule or unreadable tree: exit 2, not a trace
        typer.echo(f"❌ code-check failed: {type(exc).__name__}: {exc}", err=True)
        raise typer.Exit(2)

    if res.nothing_checked:        # never a clean result: no report, baseline or auto-resolve
        typer.echo(f"❌ Nothing was checked in {res.root}. {NOTHING}", err=True)
        raise typer.Exit(2)

    bpath = bl.path_for(res.root, baseline or None)
    if update_baseline:
        bl.write(bpath, {cf.finding.fingerprint for cf in res.findings})
        typer.echo(f"Baseline updated: {len(res.findings)} finding(s) accepted in {bpath}.",
                   err=True)
    elif new_only:
        known = bl.load(bpath)
        if not known:
            res.notes.append(f"No baseline at {bpath}: every finding counts as new.")
        res.findings = [cf for cf in res.findings if cf.finding.fingerprint not in known]
    if new_since:
        from .since import BaseNotFound, fingerprints_at
        try:
            before = fingerprints_at(res.root, new_since, opts, res.asset)
        except BaseNotFound as exc:
            typer.echo(f"❌ --new-since {new_since}: {exc}", err=True)
            raise typer.Exit(2)
        total = len(res.findings)
        res.findings = [cf for cf in res.findings if cf.finding.fingerprint not in before]
        res.notes.append(f"Only what is new since {new_since[:12]}: "
                         f"{total - len(res.findings)} earlier finding(s) not shown.")

    text = {"md": markdown, "json": to_json, "sarif": to_sarif,
            "github": annotations}[fmt](res)
    if output:
        Path(output).write_text(text, encoding="utf-8")
        typer.echo(f"Wrote {output}", err=True)
    else:
        typer.echo(text, nl=False)

    if notify:
        _notify(settings, res, opts.min_confidence)

    if fail_on != "none" and any(cf.urgency >= int(fail_on) for cf in res.findings):
        raise typer.Exit(1)


def _notify(settings, res, min_confidence: str) -> None:
    from ..state import State

    state = State(settings.state_dir)
    try:
        _record_and_push(state, settings.notify, settings.organization, res, min_confidence)
    finally:
        state.db.close()


def _record_and_push(state, notify_cfg, organization: str, res, min_confidence: str) -> None:
    """Store the findings, auto-resolve the fixed ones, send one message for the new ones."""
    from ..notify import push
    from .output import markdown
    from .pipeline import record

    new, resolved = record(state, res, min_confidence)
    if resolved:
        typer.echo(f"{len(resolved)} finding(s) no longer found: marked resolved.", err=True)
    if not new:
        typer.echo("Nothing new to send.", err=True)
        return
    new_fps = {f.fingerprint for f in new}
    sub = type(res)(**{**res.__dict__,
                       "findings": [cf for cf in res.findings if cf.finding.fingerprint in new_fps]})
    org = organization if organization not in ("", "my-org") else ""
    sent = push(markdown(sub), notify_cfg, findings=new, org=org, state=state)
    typer.echo(f"Sent {len(new)} new finding(s) to: {', '.join(sent) or 'no channel configured'}.",
               err=True)


@app.command("setup-github")
def setup_github(
    path: str = typer.Argument(".", help="Your repository."),
    ref: str = typer.Option("", "--ref", help="Vigil version to run (default: this one)."),
):
    """Write the GitHub workflow that checks every change. It never overwrites a file."""
    from .github import WORKFLOW, workflow

    root = Path(path).expanduser()
    if not (root / ".git").exists():
        typer.echo(f"❌ {root} is not the top folder of a git repository.", err=True)
        raise typer.Exit(2)
    target = root / WORKFLOW
    if target.exists():
        typer.echo(f"{target} already exists; leaving it alone.", err=True)
        raise typer.Exit(1)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(workflow(ref), encoding="utf-8")
    typer.echo(f"✅ Wrote {target}. Commit and push it: every change is checked from then on.\n"
               "To make a failed check block a merge, require \"code-check\" on your main branch:\n"
               "GitHub > Settings > Branches (or Rules). A push straight to main is checked too, "
               "but only after it lands:\nif your host deploys on push, set it to wait for "
               "GitHub checks.")


@app.command("rules")
def rules_cmd(
    stack: str = typer.Option("", "--stack", help="Only rules for this stack (e.g. supabase)."),
    fmt: str = typer.Option("text", "--format", "-f", help="text or md (the docs page)."),
):
    """List the rules with their confidence and default urgency."""
    from .rules import load_rules

    rs = load_rules()
    if stack:
        rs = [r for r in rs if not r.stacks or stack in r.stacks or "any" in r.stacks]
    if fmt == "md":
        typer.echo(rules_markdown(rs), nl=False)
        return
    for r in rs:
        stacks = ",".join(r.stacks) or "any"
        typer.echo(f"{r.id:9} {r.confidence:6} urgency {r.max_urgency}  {r.title}  [{stacks}]")


def rules_markdown(rs) -> str:
    from ..urgency import LEVELS
    from .rules import CAP

    out = ["# code-check rules", "",
           "Generated from the rule metadata by `vigil code-check rules --format md`. "
           "Do not edit by hand.", "",
           "Urgency is the default level; it is capped by confidence (medium at most "
           f"{CAP['medium']}, low at most {CAP['low']}). Some rules have variants with their "
           "own level.", "",
           "code-check is a set of heuristics. No findings does not mean no vulnerabilities.",
           "", "| Rule | Title | Confidence | Highest urgency | CWE |", "|---|---|---|---|---|"]
    for r in rs:
        out.append(f"| [{r.id}](#{r.id.lower()}) | {r.title} | {r.confidence} | "
                   f"{LEVELS[min(r.max_urgency, CAP[r.confidence])][0]} {min(r.max_urgency, CAP[r.confidence])} | "
                   f"{r.cwe} |")
    for r in rs:
        out += ["", f"## {r.id}", "", f"**{r.title}** · {r.category} · confidence "
                f"{r.confidence} · default urgency {r.urgency}"
                + (f" · {r.cwe}" if r.cwe else "") + (f" · OWASP {r.owasp}" if r.owasp else ""),
                "", r.message, "", f"**Fix:** {r.fix}"]
        if r.stacks:
            out += ["", f"Runs for: {', '.join(r.stacks)}."]
        named = [v for v in r.variants if v.name not in ("default",)]
        if len(named) > 1:
            out += ["", "Variants:"]
            for v in named:
                out.append(f"- `{v.name}`: confidence {v.confidence}, urgency {v.urgency}"
                           + (f" ({v.title})" if v.title else ""))
    return "\n".join(out) + "\n"


@app.command("update-db")
def update_db(
    ecosystems: str = typer.Option("npm,PyPI", "--ecosystems",
                                   help="OSV ecosystems to download, comma separated."),
    no_kev: bool = typer.Option(False, "--no-kev", help="Skip the CISA KEV list."),
    db: str = typer.Option("", "--db", help="Where to write the index."),
    cfg_path: str = ConfigOpt,
):
    """Download the public OSV database (and CISA KEV) into a local index. Network."""
    import httpx

    from .osv import ECOSYSTEMS, update_db as do_update

    ecos = [e.strip() for e in ecosystems.split(",") if e.strip()]
    bad = [e for e in ecos if e not in ECOSYSTEMS]
    if bad or not ecos:
        typer.echo(f"--ecosystems must be from {', '.join(ECOSYSTEMS)}", err=True)
        raise typer.Exit(2)
    settings = cfgmod.load_code_check(cfg_path)
    path = Path(db) if db else default_db(settings.state_dir)
    typer.echo(f"Building the OSV index at {path} (public data, no code leaves this machine).")
    try:
        with httpx.Client(follow_redirects=True,
                          headers={"User-Agent": "vigil-code-check"}) as http:
            counts = do_update(path, ecos, http, with_kev=not no_kev, echo=typer.echo)
    except (httpx.HTTPError, OSError) as exc:
        typer.echo(f"❌ update-db failed: {type(exc).__name__}: {exc}", err=True)
        raise typer.Exit(2)
    for eco, n in counts.items():
        typer.echo(f"✅ {eco}: {n} advisories")
    typer.echo("Scans read this file offline; run update-db again weekly.")


def watch_code_check(c, state) -> tuple[set[str], dict[str, str]]:
    """`vigil watch`: code-check every configured path (offline), alert on new findings.
    Returns the names of the paths checked and name -> error for the others."""
    from .engine import check

    cc = c.code_check
    checked: set[str] = set()
    problems: dict[str, str] = {}
    for p in cc.paths:
        root = Path(p).expanduser()
        if not root.is_dir():
            typer.echo(f"code-check: {p} is not a directory, skipped.", err=True)
            problems[f"code-check {root.name}"] = "folder not found"
            continue
        opts = build_options(cc, db=default_db(c.state_dir))
        try:
            res = check(root, opts)
        except Exception as exc:
            typer.echo(f"code-check: {p} failed: {type(exc).__name__}: {exc}", err=True)
            problems[f"code-check {root.name}"] = f"{type(exc).__name__}: {exc}"
            continue
        if res.nothing_checked:
            typer.echo(f"code-check: no code found in {p}, nothing was checked.", err=True)
            problems[f"code-check {root.name}"] = "no code found in the folder"
            continue
        typer.echo(f"code-check {res.asset}: {len(res.findings)} finding(s) "
                   f"({', '.join(f'{k}:{v}' for k, v in res.counts.items() if v) or 'none'})",
                   err=True)
        _record_and_push(state, c.notify, c.organization, res, opts.min_confidence)
        checked.add(f"code-check {root.name}")
    return checked, problems

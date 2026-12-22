"""code-check inside Vigil: state, auto-resolve, audit, Telegram summary, vigil watch."""

import shutil

import pytest
from typer.testing import CliRunner

from vigil import cli as vcli
from vigil import config as cfgmod
from vigil.codecheck import Options, check
from vigil.codecheck.pipeline import AUTO_NOTE, record
from vigil.runner import RunResult
from vigil.state import State
from vigil.telegram import format_alert, tech_steps

from .helpers import copy_fixture

runner = CliRunner()


def test_record_new_only_then_auto_resolve_and_reopen(tmp_path):
    root = copy_fixture("vibe-shop-vulnerable", tmp_path)
    state = State(tmp_path / "state")
    res = check(root, Options())
    new, resolved = record(state, res)
    assert len(new) == len(res.findings) and resolved == []
    new, _ = record(state, check(root, Options()))
    assert new == []                                   # nothing new the second time

    review = root / "components" / "Review.tsx"
    original = review.read_text()
    review.write_text(original.replace("{{ __html: review.body }}",
                                       "{{ __html: DOMPurify.sanitize(review.body) }}"))
    new, resolved = record(state, check(root, Options()))
    assert new == [] and len(resolved) == 1
    row = state.get(resolved[0])
    assert row["status"] == "resolved" and row["status_note"] == AUTO_NOTE
    assert any(r["action"] == "finding.status" and AUTO_NOTE in r["data"]
               for r in state.db.execute("SELECT * FROM audit"))

    review.write_text(original)                         # the bug comes back
    new, _ = record(state, check(root, Options()))
    assert [f.fingerprint for f in new] == resolved
    assert state.status_of(resolved[0]) == "open"
    assert state.verify_audit()
    state.db.close()


def test_partial_scans_never_auto_resolve(tmp_path):
    root = copy_fixture("vibe-shop-vulnerable", tmp_path)
    state = State(tmp_path / "state")
    record(state, check(root, Options()))
    _, resolved = record(state, check(root, Options(rules=["XSS-001"])))
    assert resolved == []                               # other rules did not run
    _, resolved = record(state, check(root, Options(staged=True)))
    assert resolved == []                               # not a full scan
    state.db.close()


def test_manual_triage_is_kept(tmp_path):
    root = copy_fixture("vibe-shop-vulnerable", tmp_path)
    state = State(tmp_path / "state")
    res = check(root, Options())
    record(state, res)
    fp = res.findings[0].finding.fingerprint
    state.set_status(fp, "ignored", note="accepted risk")
    record(state, check(root, Options()))
    assert state.status_of(fp) == "ignored"
    state.db.close()


def test_telegram_summary_and_tech_steps(tmp_path):
    root = copy_fixture("vibe-shop-vulnerable", tmp_path)
    findings = [cf.finding for cf in check(root, Options()).findings]
    text, buttons = format_alert(findings, org="Acme")
    assert "Vigil code-check" in text and "new finding" in text
    assert "vibe-shop-vulnerable" in text
    assert buttons
    pay = next(f for f in findings if f.key.startswith("PAY-001"))
    steps = tech_steps(pay)
    assert "app/api/stripe/webhook/route.ts" in steps[0] and "PAY-001" in steps[0]
    assert any("constructEvent" in s for s in steps)


CONFIG = """\
organization: Acme
domains: [example.com]
notify:
  telegram_bot_token: "123:abc"
  telegram_chat_id: "42"
code_check:
  paths: [{path}]
  min_confidence: medium
"""


@pytest.fixture
def quiet_watch(monkeypatch):
    monkeypatch.setattr(vcli, "run", lambda c, s: RunResult(domains=[]))
    monkeypatch.setattr(vcli, "deliver", lambda *a, **k: [])
    sent = []
    monkeypatch.setattr("vigil.notify.send_alert",
                        lambda token, chat, text, findings=None, **k: sent.append(findings) if findings else None)
    return sent


def test_watch_runs_code_check_and_alerts_once(tmp_path, monkeypatch, quiet_watch):
    root = copy_fixture("py-saas-vulnerable", tmp_path)
    cfg = tmp_path / "vigil.yaml"
    cfg.write_text(CONFIG.format(path=root))
    monkeypatch.setenv("VIGIL_STATE_DIR", str(tmp_path / "state"))
    r = runner.invoke(vcli.app, ["watch", "-c", str(cfg)])
    assert r.exit_code == 2                      # no verified domains, as before
    assert len(quiet_watch) == 1 and quiet_watch[0]
    assert {f.source for f in quiet_watch[0]} == {"code-check"}
    runner.invoke(vcli.app, ["watch", "-c", str(cfg)])
    assert len(quiet_watch) == 1                 # nothing new, nothing sent


def test_watch_without_code_check_block_is_unchanged(tmp_path, monkeypatch, quiet_watch):
    cfg = tmp_path / "vigil.yaml"
    cfg.write_text("organization: Acme\ndomains: [example.com]\n")
    monkeypatch.setenv("VIGIL_STATE_DIR", str(tmp_path / "state"))
    import vigil.codecheck.engine as eng
    monkeypatch.setattr(eng, "check", lambda *a, **k: pytest.fail("code-check ran"))
    r = runner.invoke(vcli.app, ["watch", "-c", str(cfg)])
    assert r.exit_code == 2 and quiet_watch == []
    assert cfgmod.load(cfg).code_check.paths == []


def test_notify_flag_records_and_sends(tmp_path, monkeypatch, quiet_watch):
    root = copy_fixture("vibe-shop-vulnerable", tmp_path)
    cfg = tmp_path / "vigil.yaml"
    cfg.write_text(CONFIG.format(path=root))
    monkeypatch.setenv("VIGIL_STATE_DIR", str(tmp_path / "state"))
    r = runner.invoke(vcli.app, ["code-check", str(root), "--notify", "-c", str(cfg)])
    assert r.exit_code == 0, r.output
    assert len(quiet_watch) == 1
    r = runner.invoke(vcli.app, ["findings", "-c", str(cfg)])
    assert "PAY-001" in r.output


def test_config_validation(tmp_path):
    assert cfgmod.code_check_config(None).paths == []
    c = cfgmod.code_check_config({"paths": "~/x", "exclude": ["a/**"], "auth_helpers": ["req"]})
    assert c.paths[0].endswith("/x") and c.exclude == ["a/**"]
    with pytest.raises(ValueError):
        cfgmod.code_check_config({"min_confidence": "maybe"})
    with pytest.raises(ValueError):
        cfgmod.code_check_config({"paths": [{"a": 1}]})


def test_config_auth_helpers_are_used(tmp_path):
    root = tmp_path / "app"
    shutil.copytree(copy_fixture("vibe-shop-vulnerable", tmp_path, use_git=False)
                    / "app" / "api" / "admin", root / "app" / "api" / "admin")
    (root / "next.config.js").write_text("module.exports = {};\n")
    p = root / "app" / "api" / "admin" / "delete-user" / "route.ts"
    p.write_text("import { requireStaff } from '@/lib/guard';\n" + p.read_text().replace(
        "const { userId }", "await requireStaff(req);\n  const { userId }"))
    ids = lambda o: {cf.rule.id for cf in check(root, o).findings}  # noqa: E731
    assert "AUTH-001" in ids(Options())
    assert "AUTH-001" not in ids(Options(auth_helpers=["requireStaff"]))

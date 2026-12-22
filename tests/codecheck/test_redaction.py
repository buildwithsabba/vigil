"""No secret value may reach any output: Markdown, JSON, SARIF, Telegram, state, audit log."""

import json

from typer.testing import CliRunner

from vigil.cli import app
from vigil.codecheck import Options, check
from vigil.codecheck.output import markdown, to_json, to_sarif
from vigil.codecheck.pipeline import record
from vigil.codecheck.redact import find_secrets, redacted, scrub
from vigil.state import State
from vigil.telegram import escalation_text, format_alert, tech_steps

from .helpers import SECRETS, copy_fixture, service_role_jwt


def _all_secrets():
    return list(SECRETS.values()) + [service_role_jwt()]


def _assert_clean(text: str):
    for s in _all_secrets():
        assert s not in text
        assert s[8:28] not in text      # not even a long fragment


def test_redacted_shape():
    v = SECRETS["stripe_live"]
    assert redacted(v) == f"{v[:4]}…({len(v)} chars)"


def test_scrub_replaces_every_known_secret():
    text = " ".join(_all_secrets())
    hits = find_secrets(text)
    assert len(hits) >= len(SECRETS)
    _assert_clean(scrub(text))


def test_every_output_is_redacted(tmp_path):
    root = copy_fixture("vibe-shop-vulnerable", tmp_path)
    (root / "lib" / "more.ts").write_text(
        "export const k = '" + SECRETS["github_pat"] + "';\n"
        "export const o = '" + SECRETS["openai"] + "';\n")
    res = check(root, Options())
    assert any(cf.rule.id == "SEC-001" for cf in res.findings)
    for text in (markdown(res), to_json(res), to_sarif(res)):
        _assert_clean(text)
    findings = [cf.finding for cf in res.findings]
    for f in findings:
        _assert_clean(f.title + f.detail + f.key + f.asset)
        _assert_clean(escalation_text(f, org="Acme"))
        _assert_clean(" ".join(tech_steps(f)))
    _assert_clean(format_alert(findings, org="Acme")[0])

    state = State(tmp_path / "state")
    record(state, res)
    dump = "\n".join(str(tuple(r)) for t in ("findings", "audit")
                     for r in state.db.execute(f"SELECT * FROM {t}"))
    _assert_clean(dump)
    state.db.close()


def test_cli_outputs_are_redacted(tmp_path):
    root = copy_fixture("vibe-shop-vulnerable", tmp_path)
    runner = CliRunner()
    for fmt in ("md", "json", "sarif"):
        r = runner.invoke(app, ["code-check", str(root), "--format", fmt,
                                "-c", str(tmp_path / "none.yaml")])
        assert r.exit_code == 0, r.output
        _assert_clean(r.output)
    r = runner.invoke(app, ["code-check", str(root), "--format", "json",
                            "-c", str(tmp_path / "none.yaml")])
    notes = [n for f in json.loads(r.output)["findings"] for n in f["notes"]]
    assert any("sk_l…(" in n for n in notes)


def test_pem_and_service_account_need_real_key_material():
    header = "-----BEGIN " + "PRIVATE KEY-----"
    body = "MIIEv" + "QIBADANBgkqhkiG9w0BAQEFAASC" + "BKcwggSjAgEAAoIBAQ" + "C7" * 10
    assert find_secrets(f"{header}\n{body}\n")
    assert not find_secrets(f"Never commit a `{header}` block.")
    sa = '{"type": "service_' + 'account", "project_id": "p", "private_key": "' + header
    assert any(h.provider.startswith("Google") for h in find_secrets(sa + "\\n" + body + '"}'))
    assert not find_secrets('detects "type": "service_' + 'account" JSON files')


def test_a_full_length_placeholder_is_not_a_key():
    from vigil.codecheck.redact import find_secrets
    assert not list(find_secrets("STRIPE_SECRET_KEY=sk_" + "live_" + "x" * 24))

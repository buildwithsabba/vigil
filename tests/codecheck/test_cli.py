"""`vigil code-check`: formats, exit codes, baseline, staged/changed, rules listing."""

import json
from pathlib import Path

from typer.testing import CliRunner

from vigil.cli import app
from vigil.codecheck.cli import rules_markdown
from vigil.codecheck.rules import load_rules

from .helpers import copy_fixture, git

runner = CliRunner()
DOCS = Path(__file__).resolve().parents[2] / "docs" / "code-check" / "rules.md"


def cc(tmp_path, *args):
    return runner.invoke(app, ["code-check", *args, "-c", str(tmp_path / "none.yaml")])


def test_default_markdown_and_exit_zero(tmp_path):
    root = copy_fixture("vibe-shop-vulnerable", tmp_path)
    r = cc(tmp_path, str(root))
    assert r.exit_code == 0
    assert "Mode: offline" in r.output and "No findings does not mean" in r.output


def test_fail_on(tmp_path):
    vuln = copy_fixture("vibe-shop-vulnerable", tmp_path)
    fixed = copy_fixture("vibe-shop-fixed", tmp_path)
    assert cc(tmp_path, str(vuln), "--fail-on", "5").exit_code == 1
    assert cc(tmp_path, str(fixed), "--fail-on", "2").exit_code == 0


def test_usage_errors_exit_two(tmp_path):
    assert cc(tmp_path, str(tmp_path / "missing")).exit_code == 2
    assert cc(tmp_path, str(tmp_path), "--format", "xml").exit_code == 2
    assert cc(tmp_path, str(tmp_path), "--fail-on", "9").exit_code == 2
    assert cc(tmp_path, str(tmp_path), "--min-confidence", "maybe").exit_code == 2


def test_options_before_path_and_output_file(tmp_path):
    root = copy_fixture("py-saas-vulnerable", tmp_path)
    out = tmp_path / "r.json"
    r = cc(tmp_path, "--format", "json", "--output", str(out), str(root))
    assert r.exit_code == 0, r.output
    data = json.loads(out.read_text())
    assert data["offline"] is True and data["findings"]


def test_rules_filter(tmp_path):
    root = copy_fixture("vibe-shop-vulnerable", tmp_path)
    r = cc(tmp_path, str(root), "--format", "json", "--rules", "pay-001,xss-001")
    assert {f["rule"] for f in json.loads(r.output)["findings"]} == {"PAY-001", "XSS-001"}


def test_baseline_and_new_only(tmp_path):
    root = copy_fixture("vibe-shop-vulnerable", tmp_path)
    r = cc(tmp_path, str(root), "--update-baseline", "--fail-on", "5")
    assert r.exit_code == 1          # the report still lists everything
    base = root / ".vigil" / "code-check-baseline.json"
    stored = json.loads(base.read_text())
    assert stored["fingerprints"] and "sk_" not in base.read_text()
    r = cc(tmp_path, str(root), "--new-only", "--fail-on", "5", "--format", "json")
    assert r.exit_code == 0 and json.loads(r.output)["findings"] == []
    (root / "lib" / "extra.ts").write_text("export const t = () => jwt.decode(token);\n"
                                           "const s = process.env.JWT_SECRET || 'x';\n")
    r = cc(tmp_path, str(root), "--new-only", "--fail-on", "5", "--format", "json")
    assert r.exit_code == 1
    assert {f["path"] for f in json.loads(r.output)["findings"]} == {"lib/extra.ts"}


def test_staged_and_changed(tmp_path):
    root = copy_fixture("vibe-shop-fixed", tmp_path)
    bad = "export const X = ({ v }) => <div dangerouslySetInnerHTML={{ __html: v }} />;\n"
    (root / "components" / "New.tsx").write_text(bad)
    r = cc(tmp_path, str(root), "--staged", "--format", "json")
    assert json.loads(r.output)["findings"] == []       # not staged yet
    git(root, "add", "components/New.tsx")
    r = cc(tmp_path, str(root), "--staged", "--format", "json", "--fail-on", "3")
    data = json.loads(r.output)
    assert r.exit_code == 1 and data["full_scan"] is False and data["files_selected"] == 1
    r = cc(tmp_path, str(root), "--changed", "HEAD", "--format", "json")
    assert [f["path"] for f in json.loads(r.output)["findings"]] == ["components/New.tsx"]


def test_rules_command(tmp_path):
    r = runner.invoke(app, ["code-check", "rules"])
    assert r.exit_code == 0 and "PAY-001" in r.output and "SUPA-002" in r.output
    r = runner.invoke(app, ["code-check", "rules", "--stack", "supabase"])
    assert "SUPA-001" in r.output


def test_rules_docs_are_generated():
    assert DOCS.read_text() == rules_markdown(load_rules()), \
        "run: vigil code-check rules --format md > docs/code-check/rules.md"

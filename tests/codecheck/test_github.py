"""Every change on GitHub: only new problems block a pull request."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

import vigil.cli as vcli

from .helpers import git

REPO = Path(__file__).resolve().parents[2]
OLD = "import jwt from 'jsonwebtoken';\nexport const s = process.env.JWT_SECRET || 'dev-secret';\n"
PKG = '{"dependencies": {"next": "15", "jsonwebtoken": "9"}}'
cli = CliRunner()


def out(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True,
                          text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "my-app"
    (root / "lib").mkdir(parents=True)
    (root / "package.json").write_text(PKG)
    (root / "lib" / "old.ts").write_text(OLD)
    git(root, "init", "-q", "-b", "main")
    git(root, "add", ".")
    git(root, "commit", "-qm", "old problem")
    return root


def scan(root, *args):
    return cli.invoke(vcli.app, ["code-check", str(root), "--fail-on", "5", *args])


def test_only_new_problems_count(repo):
    base = out(repo, "rev-parse", "HEAD")
    assert scan(repo).exit_code == 1
    # an old problem that only moved is still old
    (repo / "lib" / "old.ts").write_text("// a comment\n\n" + OLD)
    git(repo, "commit", "-qam", "move it")
    before = out(repo, "status", "--porcelain"), out(repo, "for-each-ref"), out(repo, "worktree", "list")
    r = scan(repo, "--new-since", base)
    assert r.exit_code == 0 and "1 earlier finding(s) not shown" in r.output
    (repo / "lib" / "new.ts").write_text(OLD)
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "new problem")
    r = scan(repo, "--new-since", base, "--format", "github")
    assert r.exit_code == 1
    assert r.output.startswith("::error file=lib/new.ts,line=2,title=Vigil AUTH-")
    assert "old.ts" not in r.output
    assert before[1].split()[1:] == out(repo, "for-each-ref").split()[1:]
    assert before[2].split()[0] == out(repo, "worktree", "list").split()[0]


def test_subfolder_and_folder_that_did_not_exist(repo):
    base = out(repo, "rev-parse", "HEAD")
    web = repo / "web"
    web.mkdir()
    (web / "package.json").write_text(PKG)
    (web / "a.ts").write_text(OLD)
    assert scan(web, "--new-since", base).exit_code == 1
    assert scan(repo / "lib", "--new-since", base).exit_code == 0


@pytest.mark.parametrize("ref", ["nope", "--upload-pack=x"])
def test_unknown_ref_is_an_error_not_a_pass(repo, ref):
    assert scan(repo, f"--new-since={ref}").exit_code == 2


def test_repository_hooks_do_not_run(repo):
    hook = repo / ".git" / "hooks" / "post-checkout"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text(f"#!/bin/sh\ntouch {repo.parent}/ran\n")
    hook.chmod(0o755)
    scan(repo, "--new-since", "HEAD")
    assert not (repo.parent / "ran").exists()


def test_annotations_escape_file_names(repo):
    (repo / "lib" / "a,b:c.ts").write_text(OLD)
    r = scan(repo, "--format", "github")
    assert "file=lib/a%2Cb%3Ac.ts,line=2" in r.output


def test_setup_writes_the_workflow_once(repo):
    r = cli.invoke(vcli.app, ["code-check", "setup-github", str(repo)])
    assert r.exit_code == 0, r.output
    wf = repo / ".github" / "workflows" / "vigil.yml"
    doc = yaml.safe_load(wf.read_text())
    from vigil import __version__
    assert doc["jobs"]["code-check"]["steps"][1]["uses"].endswith(f"@v{__version__}")
    assert doc["permissions"] == {"contents": "read", "security-events": "write"}
    wf.write_text("mine")
    assert cli.invoke(vcli.app, ["code-check", "setup-github", str(repo)]).exit_code == 1
    assert wf.read_text() == "mine"


def test_setup_needs_a_repository(tmp_path):
    assert cli.invoke(vcli.app, ["code-check", "setup-github", str(tmp_path)]).exit_code == 2


# --- the action's own script, on a shallow checkout like GitHub's -------------------
def run_action(tmp_path, checkout, base="", fail_on="5"):
    tools = tmp_path / "bin"
    tools.mkdir(exist_ok=True)
    (tools / "vigil").write_text(
        f"#!/bin/sh\nexec '{sys.executable}' -c 'from vigil.cli import app; app()' \"$@\"\n")
    (tools / "vigil").chmod(0o755)
    for f in ("output", "summary"):
        (tmp_path / f).write_text("")
    r = subprocess.run(
        ["bash", str(REPO / "action" / "code-check" / "run.sh")], cwd=checkout, text=True,
        capture_output=True, env={
            "PATH": f"{tools}:{os.environ['PATH']}", "HOME": str(tmp_path),
            "PYTHONPATH": str(REPO / "src"), "PYTHONDONTWRITEBYTECODE": "1",
            "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(tmp_path / "output"),
            "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"), "CC_PATH": ".",
            "CC_MIN_CONF": "medium", "CC_FAIL_ON": fail_on, "CC_BASE": base})
    pairs = dict(x.split("=", 1) for x in (tmp_path / "output").read_text().split())
    return pairs.get("exit"), r.stdout, (tmp_path / "summary").read_text(), pairs


def shallow(repo, tmp_path, name):
    git(repo, "config", "uploadpack.allowAnySHA1InWant", "true")
    git(tmp_path, "clone", "-q", "--depth=1", f"file://{repo}", name)
    return tmp_path / name


def test_action_on_a_pull_request_and_a_push(repo, tmp_path):
    base = out(repo, "rev-parse", "HEAD")
    (repo / "README.md").write_text("hello\n")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "harmless")
    co = shallow(repo, tmp_path, "co1")
    code, said, summary, pairs = run_action(tmp_path, co, base)
    assert code == "0" and "::error" not in said and "No findings" in summary
    assert "old.ts" in Path(pairs["sarif"]).read_text()        # still in the Security tab
    assert run_action(tmp_path, co)[0] == "1"                  # a push: everything counts

    (repo / "lib" / "new.ts").write_text(OLD)
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "bad change")
    code, said, summary, _ = run_action(tmp_path, shallow(repo, tmp_path, "co2"), base)
    assert code == "1" and "::error file=lib/new.ts" in said and "new.ts" in summary


def test_action_without_the_base_commit_counts_everything(repo, tmp_path):
    code, said, _, _ = run_action(tmp_path, shallow(repo, tmp_path, "co"), "0" * 40)
    assert code == "1" and "::notice::" in said


def test_action_file_calls_the_script():
    doc = yaml.safe_load((REPO / "action" / "code-check" / "action.yml").read_text())
    steps = {s["name"]: s for s in doc["runs"]["steps"] if "name" in s}
    assert steps["vigil code-check"]["run"].endswith('/run.sh"')
    assert steps["Upload SARIF"]["continue-on-error"] is True
    assert os.access(REPO / "action" / "code-check" / "run.sh", os.X_OK)

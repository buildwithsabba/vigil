"""An empty or wrong folder is never reported as clean."""

import shutil
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from vigil.cli import app
from vigil.codecheck.cli import watch_code_check
from vigil.codecheck.engine import Options, check
from vigil.codecheck.output import markdown
from vigil.codecheck.pipeline import record
from vigil.config import CodeCheckConfig
from vigil.state import State

from .helpers import copy_fixture, git

runner = CliRunner()


def cc(tmp_path, *args):
    return runner.invoke(app, ["code-check", *args, "-c", str(tmp_path / "none.yaml")])


@pytest.mark.parametrize("files", [[], ["README.md"], ["logo.png", "notes.txt"],
                                   ["node_modules/a/index.js"]])
@pytest.mark.parametrize("fmt", ["md", "json", "sarif", "github"])
def test_no_code_is_an_error_in_every_format(tmp_path, files, fmt):
    root = tmp_path / "app"
    root.mkdir()
    for name in files:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text("hello\n")
    out = tmp_path / "report"
    r = cc(tmp_path, str(root), "--format", fmt, "--output", str(out))
    assert r.exit_code == 2 and "Nothing was checked" in r.output
    assert "✅" not in r.output and not out.exists()


def test_clean_code_says_how_much_was_read_without_a_green_tick(tmp_path):
    root = tmp_path / "app"
    root.mkdir()
    (root / "main.py").write_text("print('hi')\n")
    r = cc(tmp_path, str(root))
    assert r.exit_code == 0 and "in 1 file(s)" in r.output and "✅" not in r.output


def test_staged_with_nothing_staged_is_fine(tmp_path):
    root = tmp_path / "app"
    root.mkdir()
    git(root, "init", "-q")
    r = cc(tmp_path, str(root), "--staged")
    assert r.exit_code == 0 and "No changed files to check" in r.output


def test_baseline_is_not_emptied(tmp_path):
    root = copy_fixture("vibe-shop-vulnerable", tmp_path)
    base = tmp_path / "base.json"
    assert cc(tmp_path, str(root), "--update-baseline", "--baseline", str(base)).exit_code == 0
    before = base.read_text()
    empty = tmp_path / "empty"
    empty.mkdir()
    assert cc(tmp_path, str(empty), "--update-baseline", "--baseline", str(base)).exit_code == 2
    assert base.read_text() == before


def test_open_findings_stay_open_when_the_code_is_gone(tmp_path):
    root = copy_fixture("vibe-shop-vulnerable", tmp_path)
    state = State(tmp_path / "state")
    new, _ = record(state, check(root, Options()))
    shutil.rmtree(root)
    root.mkdir()
    res = check(root, Options())
    assert "Nothing was checked" in markdown(res)
    assert record(state, res) == ([], [])

    cfg = SimpleNamespace(code_check=CodeCheckConfig(paths=[str(root)]), notify=None,
                          state_dir=str(tmp_path / "state"), organization="")
    ok, bad = watch_code_check(cfg, state)
    assert ok == set() and list(bad.values()) == ["no code found in the folder"]
    assert new and all(state.status_of(f.fingerprint) == "open" for f in new)
    state.db.close()


def test_missing_config_is_a_sentence_not_a_traceback(tmp_path):
    r = runner.invoke(app, ["watch", "-c", str(tmp_path / "vigil.yaml")])
    assert r.exit_code == 2 and "vigil init" in r.output

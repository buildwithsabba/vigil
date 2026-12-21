"""Every rule ships examples: each `bad` must trigger it, each `good` must not."""

from pathlib import Path

import pytest

from vigil.codecheck import Options, check
from vigil.codecheck.rules import load_rules

from .helpers import materialise

CASES = [(r.id, kind, i, ex) for r in load_rules() for kind in ("bad", "good")
         for i, ex in enumerate(r.examples[kind])]


def test_every_rule_has_examples():
    for r in load_rules():
        assert r.examples["bad"] and r.examples["good"], r.id


@pytest.mark.parametrize("rule_id,kind,i,example", CASES,
                         ids=[f"{c[0]}-{c[1]}-{c[2]}" for c in CASES])
def test_rule_example(tmp_path: Path, rule_id, kind, i, example):
    root = tmp_path / "repo"
    root.mkdir()
    db = materialise(example, root)
    res = check(root, Options(gate_stacks=False, osv_db=db, min_confidence="low"))
    ids = {cf.rule.id for cf in res.findings}
    if kind == "bad":
        assert rule_id in ids, f"{rule_id} bad example {i} not detected (got {sorted(ids)})"
    else:
        assert rule_id not in ids, f"{rule_id} good example {i} flagged"

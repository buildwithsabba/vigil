"""SARIF output validates against the vendored SARIF 2.1.0 schema."""

import json
from pathlib import Path

import jsonschema

from vigil.codecheck import Options, check
from vigil.codecheck.output import to_sarif

from .helpers import copy_fixture

SCHEMA = json.loads((Path(__file__).parent / "data" / "sarif-schema-2.1.0.json").read_text())


def test_sarif_is_valid_and_complete(tmp_path):
    res = check(copy_fixture("vibe-shop-vulnerable", tmp_path), Options())
    doc = json.loads(to_sarif(res))
    jsonschema.validate(doc, SCHEMA)
    run = doc["runs"][0]
    assert len(run["results"]) == len(res.findings)
    ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    for r in run["results"]:
        assert ids[r["ruleIndex"]] == r["ruleId"]
        assert r["partialFingerprints"]["vigilAnchor/v1"]
        assert r["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
    sev = {r["id"]: r["properties"]["security-severity"] for r in run["tool"]["driver"]["rules"]}
    assert sev["PAY-001"] == "9.5"


def test_sarif_empty_run_is_valid(tmp_path):
    res = check(copy_fixture("py-saas-fixed", tmp_path), Options())
    doc = json.loads(to_sarif(res))
    jsonschema.validate(doc, SCHEMA)
    assert doc["runs"][0]["results"] == []

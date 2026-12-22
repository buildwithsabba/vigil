"""GitHub output (annotations on the changed lines) and the workflow file that runs it."""

from __future__ import annotations

from pathlib import Path

from .. import __version__
from .engine import CheckResult
from .redact import scrub

WORKFLOW = Path(".github") / "workflows" / "vigil.yml"
MAX_ANNOTATIONS = 10        # GitHub shows ten errors and ten warnings per step


def _data(s: str) -> str:
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _prop(s: str) -> str:
    return _data(s).replace(":", "%3A").replace(",", "%2C")


def annotations(res: CheckResult) -> str:
    """One workflow command per finding; file names and messages are escaped."""
    out, used = [], {"error": 0, "warning": 0}
    for cf in res.findings:
        level = "error" if cf.urgency >= 5 else "warning"
        used[level] += 1
        if used[level] > MAX_ANNOTATIONS:
            continue
        msg = f"{cf.lead.message or cf.rule.message} Fix: {cf.rule.fix}"
        out.append(f"::{level} file={_prop(cf.path)},line={max(1, cf.lead.line)},"
                   f"title={_prop('Vigil ' + cf.rule.id + ': ' + (cf.lead.title or cf.rule.title))}"
                   f"::{_data(' '.join(msg.split()))}")
    return scrub("\n".join(out) + "\n") if out else ""


def workflow(ref: str = "") -> str:
    return f"""\
# Vigil checks every change to this repository for common security mistakes.
# It runs on GitHub's machines; your code is not sent anywhere else.
name: Vigil

on:
  push:
    branches: [main, master]
  pull_request:

permissions:
  contents: read
  security-events: write     # results in the Security tab, where the plan includes it

jobs:
  code-check:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v6
      - uses: buildwithsabba/vigil/action/code-check@{ref or 'v' + __version__}
        with:
          fail-on: "5"       # stop only on "Act today"; lower it to be stricter
"""

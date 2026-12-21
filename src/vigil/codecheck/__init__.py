"""`vigil code-check`: static checks of the user's own code, offline by default.

Entry point: `check(path, Options(...)) -> CheckResult`. See docs/design/code-check-brief.md.
"""

from .engine import SOURCE, CheckResult, CodeFinding, Options, check

__all__ = ["SOURCE", "CheckResult", "CodeFinding", "Options", "check"]

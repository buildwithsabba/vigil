"""Stable anchors: a finding keeps its fingerprint when code above it moves.

anchor = sha256(normalised matched text | enclosing symbol)[:12]. The line number is
never part of it, so inserting lines above a match changes nothing, while editing the
matched line itself does.
"""

from __future__ import annotations

import bisect
import hashlib
import re

_SYMBOL = re.compile(
    r"""^[ \t]*(?:
        (?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*(?P<f>[A-Za-z_$][\w$]*)
      | (?:export\s+)?(?:const|let|var)\s+(?P<v>[A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*(?::[^=]+)?=>
      | (?:export\s+)?(?:const|let|var)\s+(?P<v2>[A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function
      | (?:export\s+)?(?:default\s+)?class\s+(?P<c>[A-Za-z_$][\w$]*)
      | (?:async\s+)?def\s+(?P<d>\w+)
      | class\s+(?P<pc>\w+)
      | (?:app|router|server)\.(?P<r>get|post|put|patch|delete|all|use)\s*\(\s*['"`](?P<rp>[^'"`]*)
      | create\s+(?:or\s+replace\s+)?(?:table|function|policy|view)\s+(?:if\s+not\s+exists\s+)?(?P<s>"[^"]+"(?:\.\"?[\w]+\"?)?|[\w.]+)
    )""", re.X | re.I | re.M)


class LineIndex:
    """Offset -> 1-based line number, and the enclosing symbol of an offset."""

    def __init__(self, text: str):
        self.text = text
        self.starts = [0] + [m.end() for m in re.finditer(r"\n", text)]
        self._symbols: list[tuple[int, str]] | None = None

    def line(self, offset: int) -> int:
        return bisect.bisect_right(self.starts, offset)

    def line_text(self, line: int) -> str:
        if line < 1 or line > len(self.starts):
            return ""
        start = self.starts[line - 1]
        end = self.starts[line] - 1 if line < len(self.starts) else len(self.text)
        return self.text[start:end]

    def symbols(self) -> list[tuple[int, str]]:
        if self._symbols is None:
            out = []
            for m in _SYMBOL.finditer(self.text):
                name = next((g for g in (m.group("f"), m.group("v"), m.group("v2"),
                                         m.group("c"), m.group("d"), m.group("pc"),
                                         m.group("s")) if g), None)
                if name is None and m.group("r"):
                    name = f"{m.group('r').lower()} {m.group('rp')}"
                if name:
                    out.append((m.start(), name))
            self._symbols = out
        return self._symbols

    def enclosing(self, offset: int) -> str:
        syms = self.symbols()
        i = bisect.bisect_right([s for s, _ in syms], offset) - 1
        return syms[i][1] if i >= 0 else ""


def normalise(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


def anchor(matched: str, symbol: str) -> str:
    return hashlib.sha256(f"{normalise(matched)}|{symbol}".encode()).hexdigest()[:12]

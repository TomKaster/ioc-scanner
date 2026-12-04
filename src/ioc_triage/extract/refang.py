"""Undo common defanging (``hxxp``, ``[.]``, ``(dot)``, ``[@]``, ``[:]`` ...).

``refang_with_map`` also returns, for every character of the refanged text, the span it came from
in the original text, so the extractor can report each indicator exactly as it appeared.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_OPEN = r"[\[\(\{]"
_CLOSE = r"[\]\)\}]"

# Order matters: longer / more specific tokens first.
_RULES: list[tuple[str, str]] = [
    (r"\bhxxps\b", "https"),  # case-insensitive; output is always lowercase
    (r"\bhxxp\b", "http"),
    (r"\bfxps(?=://)", "ftps"),
    (r"\bfxp(?=://)", "ftp"),
    (_OPEN + r"\s*:\s*//\s*" + _CLOSE, "://"),  # [://]
    (_OPEN + r"\s*:\s*" + _CLOSE, ":"),  # [:]
    (_OPEN + r"\s*/\s*" + _CLOSE, "/"),  # [/]
    (_OPEN + r"\s*\.\s*" + _CLOSE, "."),  # [.] (.) {.}
    (r"\s?" + _OPEN + r"\s*dot\s*" + _CLOSE + r"\s?", "."),  # [dot] (dot), spaces optional
    (_OPEN + r"\s*@\s*" + _CLOSE, "@"),  # [@] (@)
    (r"\s?" + _OPEN + r"\s*at\s*" + _CLOSE + r"\s?", "@"),  # [at] (at), spaces optional
    (r"\\\.", "."),  # escaped dot: example\.com
]

_COMBINED = re.compile(
    "|".join(f"(?P<r{i}>{pattern})" for i, (pattern, _) in enumerate(_RULES)),
    re.IGNORECASE,
)


@dataclass(frozen=True)
class RefangedText:
    text: str
    starts: list[int]  # starts[i]: offset in the original of refanged char i
    ends: list[int]  # ends[i]: end offset (exclusive) in the original of refanged char i
    source: str

    def original_span(self, start: int, end: int) -> str:
        """Return the original text that produced ``text[start:end]``."""
        if start >= end:
            return ""
        return self.source[self.starts[start] : self.ends[end - 1]]


def refang_with_map(source: str) -> RefangedText:
    out: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    pos = 0
    for match in _COMBINED.finditer(source):
        for i in range(pos, match.start()):
            out.append(source[i])
            starts.append(i)
            ends.append(i + 1)
        group = match.lastgroup
        assert group is not None
        replacement = _RULES[int(group[1:])][1]
        for ch in replacement:
            out.append(ch)
            starts.append(match.start())
            ends.append(match.end())
        pos = match.end()
    for i in range(pos, len(source)):
        out.append(source[i])
        starts.append(i)
        ends.append(i + 1)
    return RefangedText("".join(out), starts, ends, source)


def refang(text: str) -> str:
    """Return ``text`` with common defanging undone."""
    return refang_with_map(text).text

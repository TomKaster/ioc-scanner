"""Candidate regexes. They are deliberately loose; the extractor validates every candidate
(``ipaddress`` for IPs, the Public Suffix List for domains) before keeping it."""

from __future__ import annotations

import re

# --- URLs -------------------------------------------------------------------------------------
# Scheme, then either a bracketed IPv6 host or a run of non-space characters. Trailing
# punctuation is trimmed afterwards by ``strip_trailing``.
URL = re.compile(
    r"\b(?:https?|ftps?|sftp)://[^\s<>\"'`\\^{}|]+",
    re.IGNORECASE,
)

# --- Email ------------------------------------------------------------------------------------
EMAIL = re.compile(
    r"(?<![\w.%+-])[\w.%+-]+@(?:[^\W_](?:[\w-]{0,61}[^\W_])?\.)+[^\W\d_][\w-]*[^\W_]",
)

# --- IP addresses -----------------------------------------------------------------------------
# Not preceded by a word char or dot, not followed by a word char/hyphen or a dot + word char,
# so ``1.2.3.4.5`` and ``v1.2.3.4a`` produce nothing.
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w-]|\.\w)")

# Any token of hex digits, colons and dots with at least two colons, plus an optional zone id.
# ``ipaddress.IPv6Address`` decides whether it really is one (times and MACs are rejected).
# The dotted-quad tail is tried first so ``::ffff:8.8.8.8`` is not cut at ``::ffff:8``.
IPV6 = re.compile(
    r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{1,4})?"
    r"(?:%[0-9A-Za-z._-]+)?(?![\w:]|\.\d)"
)

# --- Hashes -----------------------------------------------------------------------------------
# Exact-length hex runs not embedded in longer alphanumeric runs.
_HEX_BOUNDARY_BEFORE = r"(?<![0-9A-Za-z])"
_HEX_BOUNDARY_AFTER = r"(?![0-9A-Za-z])"
SHA256 = re.compile(_HEX_BOUNDARY_BEFORE + r"[0-9A-Fa-f]{64}" + _HEX_BOUNDARY_AFTER)
SHA1 = re.compile(_HEX_BOUNDARY_BEFORE + r"[0-9A-Fa-f]{40}" + _HEX_BOUNDARY_AFTER)
MD5 = re.compile(_HEX_BOUNDARY_BEFORE + r"[0-9A-Fa-f]{32}" + _HEX_BOUNDARY_AFTER)

# --- Domains ----------------------------------------------------------------------------------
# Labels of letters/digits/hyphens (Unicode letters allowed for IDNs); the last label must start
# with a letter. Not preceded by a word char, ``@``, ``.`` or ``-``; not followed by a word
# char/hyphen or by ``.`` + word char (so a match never stops in the middle of a longer name).
_LABEL = r"[^\W_](?:(?:[^\W_]|-){0,61}[^\W_])?"
_TLD = r"[^\W\d_](?:(?:[^\W_]|-){0,61}[^\W_])"
DOMAIN = re.compile(rf"(?<![\w@.-])(?:{_LABEL}\.)+{_TLD}(?![\w-]|\.\w)")

# --- Trailing punctuation ---------------------------------------------------------------------
_TRAILING = ".,;:!?'\"*"
_PAIRS = {")": "(", "]": "[", "}": "{", ">": "<"}


def strip_trailing(candidate: str) -> str:
    """Trim sentence punctuation and unbalanced closing brackets from the end of a URL."""
    while candidate:
        last = candidate[-1]
        unbalanced = last in _PAIRS and candidate.count(last) > candidate.count(_PAIRS[last])
        if last not in _TRAILING and not unbalanced:
            break
        candidate = candidate[:-1]
    return candidate

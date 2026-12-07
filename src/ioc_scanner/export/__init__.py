"""Exporters: ticket-ready Markdown, plain text, CSV and JSON."""

from __future__ import annotations

from collections.abc import Callable, Mapping

from ioc_scanner.export import csv_, json_, markdown, text
from ioc_scanner.export.common import defang
from ioc_scanner.models import Run

Renderer = Callable[..., str]

FORMATS: dict[str, Renderer] = {
    "md": markdown.render,
    "txt": text.render,
    "csv": csv_.render,
    "json": json_.render,
}
# md and txt are for pasting into tickets and chat, so they defang by default.
DEFANG_BY_DEFAULT = frozenset({"md", "txt"})


def render(run: Run, fmt: str, names: Mapping[str, str], *, defang: bool | None = None) -> str:
    if fmt not in FORMATS:
        raise ValueError(f"unknown format {fmt!r}; choose from {', '.join(FORMATS)}")
    do_defang = fmt in DEFANG_BY_DEFAULT if defang is None else defang
    return FORMATS[fmt](run, names, defang_values=do_defang)


__all__ = ["DEFANG_BY_DEFAULT", "FORMATS", "defang", "render"]

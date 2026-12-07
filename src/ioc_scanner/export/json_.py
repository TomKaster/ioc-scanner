"""JSON: the whole run (indicators, every source result with its raw answer, verdicts)."""

from __future__ import annotations

from collections.abc import Mapping

from ioc_scanner.models import Run


def render(run: Run, names: Mapping[str, str], *, defang_values: bool = False) -> str:
    return run.model_dump_json(indent=2) + "\n"

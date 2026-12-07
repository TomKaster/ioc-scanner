"""Plain text for places that don't render Markdown (chat, email, a terminal)."""

from __future__ import annotations

from collections.abc import Mapping

from ioc_scanner.export.common import defang, defang_derived, defang_url, rows, tally, timestamp
from ioc_scanner.models import ReasonSeverity, Run


def render(run: Run, names: Mapping[str, str], *, defang_values: bool = True) -> str:
    table = rows(run)
    out = [f"IOC Scanner: {tally(run)} ({len(table)} indicator(s), {timestamp(run)})"]
    width = max((len(row.verdict.level.label) for row in table), default=0)
    for row in table:
        ind = row.indicator
        shown = defang(ind) if defang_values else ind.value
        out.append("")
        out.append(
            f"{row.verdict.level.label.upper():<{width}}  {shown}  ({ind.type.value}, "
            f"sources {row.verdict.coverage})"
        )
        if ind.derived_from:
            src = defang_derived(ind.derived_from, run) if defang_values else ind.derived_from
            out.append(f"  derived from {src}")
        stripped = row.queried_as()
        if stripped:
            out.append(
                f"  queried as stripped URL {defang_url(stripped) if defang_values else stripped}"
            )
        for reason in row.reasons:
            prefix = "(info) " if reason.severity == ReasonSeverity.INFO else ""
            out.append(f"  - {prefix}{reason.text}")
        for note in row.notes(names):
            out.append(f"  - {note}")
        for name, url in row.links(names):
            out.append(f"  {name}: {url}")
    return "\n".join(out) + "\n"

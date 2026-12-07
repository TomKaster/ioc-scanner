"""Ticket-ready Markdown: a summary line, a verdict table, then the reasons and source links
for each indicator. Indicators are defanged by default so the ticket never auto-links them."""

from __future__ import annotations

from collections.abc import Mapping

from ioc_scanner.export.common import (
    Row,
    defang,
    defang_derived,
    defang_url,
    rows,
    tally,
    timestamp,
)
from ioc_scanner.models import ReasonSeverity, Run, VerdictLevel

_BADGE = {
    VerdictLevel.MALICIOUS: "**MALICIOUS**",
    VerdictLevel.SUSPICIOUS: "**SUSPICIOUS**",
    VerdictLevel.NO_DETECTIONS: "no detections",
    VerdictLevel.UNKNOWN: "unknown",
}


def cell(text: str) -> str:
    """Make text safe inside a Markdown table cell."""
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").strip()


def code(text: str) -> str:
    """Inline code that survives backticks in the text."""
    fence = "``" if "`" in text else "`"
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def _shown(row: Row, do_defang: bool) -> str:
    return defang(row.indicator) if do_defang else row.indicator.value


def render(run: Run, names: Mapping[str, str], *, defang_values: bool = True) -> str:
    table = rows(run)
    out: list[str] = [
        f"**IOC Scanner: {tally(run)}** ({len(table)} indicator(s), {timestamp(run)})",
        "",
    ]
    if not table:
        return "\n".join(out)

    out += [
        "| Indicator | Type | Verdict | Top reason | Sources |",
        "|---|---|---|---|---|",
    ]
    for row in table:
        top = next((r.text for r in row.reasons if r.severity != ReasonSeverity.INFO), None)
        top = top or (row.reasons[0].text if row.reasons else "")
        if not top:
            notes = row.notes(names)
            top = f"_{notes[0]}_" if notes else ""
        out.append(
            f"| {cell(code(_shown(row, defang_values)))} | {row.indicator.type.value} "
            f"| {_BADGE[row.verdict.level]} | {cell(top)} | {row.verdict.coverage} |"
        )

    out += ["", "### Details", ""]
    for row in table:
        heading = f"#### {code(_shown(row, defang_values))} ({row.indicator.type.value}): "
        out.append(heading + _BADGE[row.verdict.level])
        if row.indicator.derived_from:
            derived = row.indicator.derived_from
            if defang_values:
                derived = defang_derived(derived, run)
            out.append(f"_Derived from {code(derived)}_")
        stripped = row.queried_as()
        if stripped:
            shown = stripped if not defang_values else defang_url(stripped)
            out.append(f"_Queried as stripped URL: {code(shown)}_")
        for reason in row.reasons:
            prefix = "(info) " if reason.severity == ReasonSeverity.INFO else ""
            out.append(f"- {prefix}{reason.text}")
        for note in row.notes(names):
            out.append(f"- _{note}_")
        if not row.reasons and not row.notes(names):
            out.append("- No rule matched.")
        links = row.links(names)
        if links:
            out.append("- Links: " + ", ".join(f"[{name}]({url})" for name, url in links))
        out.append("")
    return "\n".join(out).rstrip() + "\n"

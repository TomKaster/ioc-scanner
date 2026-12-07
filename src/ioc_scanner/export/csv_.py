"""CSV: one row per indicator, for spreadsheets and SIEM imports. Values are not defanged
unless asked (``--defang``).

Cells that a spreadsheet would run as a formula (starting with ``= + - @``, tab or CR) get a
leading apostrophe: reasons and notes carry text from third-party sources."""

from __future__ import annotations

import csv
import io
from collections.abc import Mapping

from ioc_scanner.export.common import defang, defang_derived, rows
from ioc_scanner.models import Run

COLUMNS = (
    "indicator",
    "type",
    "as_written",
    "derived_from",
    "verdict",
    "reasons",
    "notes",
    "sources_answered",
    "sources_applicable",
    "links",
)
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def safe(value: str) -> str:
    return "'" + value if value.startswith(_FORMULA_START) else value


def render(run: Run, names: Mapping[str, str], *, defang_values: bool = False) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(COLUMNS)
    for row in rows(run):
        ind = row.indicator
        writer.writerow(
            safe(str(v))
            for v in (
                defang(ind) if defang_values else ind.value,
                ind.type.value,
                ind.original,
                _derived(ind.derived_from, run, defang_values),
                row.verdict.level.value,
                "; ".join(r.text for r in row.reasons),
                "; ".join(row.notes(names)),
                row.verdict.coverage.answered,
                row.verdict.coverage.applicable,
                " ".join(url for _, url in row.links(names)),
            )
        )
    return buf.getvalue()


def _derived(value: str | None, run: Run, do_defang: bool) -> str:
    if not value:
        return ""
    return defang_derived(value, run) if do_defang else value

"""The results table: one row per indicator, filled in live as the worker's results arrive.

Each new result re-scores just its indicator, so the verdict and coverage update in place.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPersistentModelIndex, Qt

from ioc_scanner.export.common import Row
from ioc_scanner.gui.theme import mono_font
from ioc_scanner.models import (
    Indicator,
    IndicatorType,
    Run,
    SourceResult,
    SourceStatus,
    Verdict,
    VerdictLevel,
)
from ioc_scanner.verdict import RuleSet, score

COLUMNS = ("Indicator", "Type", "Verdict", "Top reason", "Sources")
COL_INDICATOR, COL_TYPE, COL_VERDICT, COL_REASON, COL_SOURCES = range(len(COLUMNS))

# Extra roles: the verdict level's value, and whether lookups are still running for the row.
LEVEL_ROLE = Qt.ItemDataRole.UserRole
CHECKING_ROLE = Qt.ItemDataRole.UserRole + 1
CHECKING_TEXT = "Checking..."

Key = tuple[IndicatorType, str]
_ModelIndex = QModelIndex | QPersistentModelIndex


class _Item:
    __slots__ = ("expected", "indicator", "results", "verdict")

    def __init__(self, indicator: Indicator, expected: int) -> None:
        self.indicator = indicator
        self.expected = expected
        self.results: list[SourceResult] = []
        self.verdict: Verdict | None = None

    @property
    def received(self) -> int:
        return sum(1 for r in self.results if r.status != SourceStatus.SKIPPED_NO_KEY)

    @property
    def pending(self) -> int:
        return max(0, self.expected - self.received)


class ResultsModel(QAbstractTableModel):
    def __init__(self, parent: object = None) -> None:
        super().__init__(parent)  # type: ignore[arg-type]
        self._items: list[_Item] = []
        self._rows: dict[Key, int] = {}
        self._rules: RuleSet | None = None
        self.names: dict[str, str] = {}
        self.finished = False

    # --- filling ------------------------------------------------------------------------

    def start(
        self,
        indicators: list[Indicator],
        names: Mapping[str, str],
        rules: RuleSet,
        expected: Mapping[Key, int],
    ) -> None:
        """A new scan: one row per indicator, nothing answered yet."""
        self.beginResetModel()
        self._items = [_Item(i, expected.get(i.key, 0)) for i in indicators]
        self._rows = {item.indicator.key: n for n, item in enumerate(self._items)}
        self._rules = rules
        self.names = dict(names)
        self.finished = False
        for item in self._items:
            item.verdict = score(item.indicator, [], rules, self.names)
        self.endResetModel()

    def add_result(self, result: SourceResult) -> None:
        row = self._rows.get(result.indicator.key)
        if row is None or self._rules is None:
            return
        item = self._items[row]
        item.results.append(result)
        item.verdict = score(item.indicator, item.results, self._rules, self.names)
        self.dataChanged.emit(self.index(row, 0), self.index(row, len(COLUMNS) - 1))

    def set_run(self, run: Run, names: Mapping[str, str]) -> None:
        """Show a finished run (the end of a scan, or one loaded from history)."""
        self.beginResetModel()
        by_key: dict[Key, list[SourceResult]] = {}
        for r in run.results:
            by_key.setdefault(r.indicator.key, []).append(r)
        self._items = []
        for verdict in run.verdicts:
            results = by_key.get(verdict.indicator.key, [])
            item = _Item(verdict.indicator, 0)
            item.results = list(results)
            item.expected = item.received
            item.verdict = verdict
            self._items.append(item)
        self._rows = {item.indicator.key: n for n, item in enumerate(self._items)}
        self._rules = None
        self.names = dict(names)
        self.finished = True
        self.endResetModel()

    def mark_finished(self) -> None:
        """A cancelled scan: lookups that never came are no longer pending."""
        self.finished = True
        for item in self._items:
            item.expected = item.received
        if self._items:
            self.dataChanged.emit(self.index(0, 0), self.index(len(self._items) - 1, 0))

    def clear(self) -> None:
        self.beginResetModel()
        self._items = []
        self._rows = {}
        self.endResetModel()

    # --- reading ------------------------------------------------------------------------

    def indicator_at(self, row: int) -> Indicator:
        return self._items[row].indicator

    def results_at(self, row: int) -> list[SourceResult]:
        return list(self._items[row].results)

    def verdict_at(self, row: int) -> Verdict | None:
        return self._items[row].verdict

    def pending_total(self) -> int:
        return sum(item.pending for item in self._items)

    def row_of(self, key: Key) -> int | None:
        return self._rows.get(key)

    # --- Qt model API -------------------------------------------------------------------

    def rowCount(self, parent: _ModelIndex = QModelIndex()) -> int:  # noqa: B008
        return 0 if parent.isValid() else len(self._items)

    def columnCount(self, parent: _ModelIndex = QModelIndex()) -> int:  # noqa: B008
        return 0 if parent.isValid() else len(COLUMNS)

    def headerData(
        self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole
    ) -> Any:
        if orientation != Qt.Orientation.Horizontal:
            return None
        if role == Qt.ItemDataRole.DisplayRole:
            return COLUMNS[section]
        if role == Qt.ItemDataRole.TextAlignmentRole and section in (COL_VERDICT, COL_SOURCES):
            return int(Qt.AlignmentFlag.AlignCenter)
        return None

    def data(self, index: _ModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid() or index.row() >= len(self._items):
            return None
        item = self._items[index.row()]
        col = index.column()
        level = item.verdict.level if item.verdict else VerdictLevel.UNKNOWN
        if role == Qt.ItemDataRole.DisplayRole:
            return self._display(item, col)
        if role == Qt.ItemDataRole.ToolTipRole:
            if col == COL_INDICATOR:
                ind = item.indicator
                lines = [ind.value]
                if ind.original != ind.value:
                    lines.append(f"as written: {ind.original}")
                if ind.derived_from:
                    lines.append(f"derived from {ind.derived_from}")
                return "\n".join(lines)
            if col == COL_REASON:
                return "\n".join(self.reason_lines(item))
            return None
        if role == Qt.ItemDataRole.TextAlignmentRole:
            centre = col in (COL_VERDICT, COL_SOURCES)
            horizontal = Qt.AlignmentFlag.AlignCenter if centre else Qt.AlignmentFlag.AlignLeft
            return int(horizontal | Qt.AlignmentFlag.AlignVCenter)
        if role == Qt.ItemDataRole.FontRole and col == COL_INDICATOR:
            return mono_font()
        if role == LEVEL_ROLE:
            return level.value
        if role == CHECKING_ROLE:
            return self._checking(item)
        return None

    # --- cell text ----------------------------------------------------------------------

    @staticmethod
    def _checking(item: _Item) -> bool:
        return item.pending > 0 and (item.verdict is None or not item.verdict.reasons)

    def _display(self, item: _Item, col: int) -> str:
        ind = item.indicator
        if col == COL_INDICATOR:
            return f"{ind.value}  (from {ind.derived_from})" if ind.derived_from else ind.value
        if col == COL_TYPE:
            return ind.type.value
        if col == COL_VERDICT:
            if self._checking(item):
                return CHECKING_TEXT
            return item.verdict.level.label.capitalize() if item.verdict else ""
        if col == COL_REASON:
            lines = self.reason_lines(item)
            return lines[0] if lines else ""
        if col == COL_SOURCES:
            cov = str(item.verdict.coverage) if item.verdict else "0/0"
            return f"{cov} ({item.pending} pending)" if item.pending else cov
        return ""

    def reason_lines(self, item: _Item) -> list[str]:
        """Reasons first, then why sources didn't answer (as the exports do)."""
        if item.verdict is None:
            return []
        lines = [r.text for r in item.verdict.reasons]
        if item.pending and not lines:
            return [f"waiting for {item.pending} source(s)"]
        notes = Row(item.verdict, item.results).notes(self.names)
        if not lines:
            if item.verdict.level == VerdictLevel.NO_DETECTIONS:
                lines.append("seen by VirusTotal with no detections; no rule matched")
            elif item.verdict.coverage.answered:
                lines.append("no rule matched")
            elif not item.results:
                lines.append("no source checks this indicator type")
        return lines + notes

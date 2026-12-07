"""The detail pane: an overview tab for the selected indicator, then one tab per source with its
summary, signals, an "Open in browser" link and the raw JSON."""

from __future__ import annotations

import json
from collections.abc import Mapping

from PySide6.QtCore import Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QFont, QFontDatabase
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ioc_triage.export.common import Row
from ioc_triage.models import Indicator, SourceResult, SourceStatus, Verdict

STATUS_LABELS: dict[SourceStatus, str] = {
    SourceStatus.OK: "found",
    SourceStatus.NOT_FOUND: "not seen",
    SourceStatus.SKIPPED_NO_KEY: "no API key",
    SourceStatus.UNSUPPORTED: "unsupported",
    SourceStatus.RATE_LIMITED: "rate limited",
    SourceStatus.QUOTA_EXHAUSTED: "quota used up",
    SourceStatus.ERROR: "error",
}


def _label(text: str, *, bold: bool = False) -> QLabel:
    label = QLabel(text)
    label.setWordWrap(True)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    if bold:
        font = label.font()
        font.setBold(True)
        label.setFont(font)
    return label


def _mono() -> QFont:
    return QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)


class SourceTab(QWidget):
    """One source's answer for one indicator."""

    def __init__(self, result: SourceResult, display_name: str) -> None:
        super().__init__()
        self.result = result
        layout = QVBoxLayout(self)
        status = STATUS_LABELS[result.status]
        extra = []
        if result.from_cache:
            extra.append("from cache")
        if result.queried_as:
            extra.append(f"queried as {result.queried_as}")
        if result.fetched_at:
            extra.append(f"fetched {result.fetched_at:%Y-%m-%d %H:%M} UTC")
        head = f"{display_name}: {status}" + (f" ({'; '.join(extra)})" if extra else "")
        layout.addWidget(_label(head, bold=True))
        summary = result.summary or result.error or ""
        if summary:
            layout.addWidget(_label(summary))

        row = QHBoxLayout()
        self.open_button = QPushButton("Open in browser")
        self.open_button.setEnabled(bool(result.link))
        if result.link:
            self.open_button.setToolTip(result.link)
            self.open_button.clicked.connect(self._open)
        row.addWidget(self.open_button)
        row.addStretch(1)
        layout.addLayout(row)

        if result.signals:
            self.signals = QTreeWidget()
            self.signals.setHeaderLabels(["Signal", "Value"])
            self.signals.setRootIsDecorated(False)
            for sig in result.signals:
                value = ", ".join(map(str, sig.value)) if isinstance(sig.value, list) else sig.value
                QTreeWidgetItem(self.signals, [sig.name, str(value)])
            self.signals.resizeColumnToContents(0)
            self.signals.setMaximumHeight(160)
            layout.addWidget(self.signals)

        self.raw = QPlainTextEdit()
        self.raw.setReadOnly(True)
        self.raw.setFont(_mono())
        if result.raw is not None:
            self.raw.setPlainText(json.dumps(result.raw, indent=2, ensure_ascii=False))
        elif result.status in (SourceStatus.OK, SourceStatus.NOT_FOUND):
            self.raw.setPlainText(
                "(The raw response is no longer in the local cache. The summary and signals "
                "above are from the saved run.)"
            )
        else:
            self.raw.setPlainText("(no response)")
        layout.addWidget(self.raw, 1)

    def _open(self) -> None:
        if self.result.link:
            QDesktopServices.openUrl(QUrl(self.result.link))


class DetailPane(QTabWidget):
    upload_requested = Signal(object)  # Indicator

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._placeholder()

    def _placeholder(self) -> None:
        self.clear()
        self.addTab(_label("Select an indicator to see each source's answer."), "Details")

    def show_nothing(self) -> None:
        self._placeholder()

    def show_indicator(
        self,
        indicator: Indicator,
        verdict: Verdict | None,
        results: list[SourceResult],
        names: Mapping[str, str],
        *,
        can_upload: bool = False,
    ) -> None:
        current = self.tabText(self.currentIndex()) if self.count() else ""
        self.clear()
        self.addTab(self._overview(indicator, verdict, results, names, can_upload), "Overview")
        for result in results:
            if result.status == SourceStatus.SKIPPED_NO_KEY:
                continue
            name = names.get(result.source, result.source)
            self.addTab(SourceTab(result, name), name)
        # Keep the same source's tab open when moving between indicators.
        for i in range(self.count()):
            if self.tabText(i) == current:
                self.setCurrentIndex(i)
                break

    def _overview(
        self,
        indicator: Indicator,
        verdict: Verdict | None,
        results: list[SourceResult],
        names: Mapping[str, str],
        can_upload: bool,
    ) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(_label(f"{indicator.type.value}: {indicator.value}", bold=True))
        if indicator.original != indicator.value:
            layout.addWidget(_label(f"As written: {indicator.original}"))
        if indicator.derived_from:
            layout.addWidget(_label(f"Derived from {indicator.derived_from}"))
        if verdict is not None:
            layout.addWidget(
                _label(f"Verdict: {verdict.level.label} (sources {verdict.coverage})", bold=True)
            )
            for reason in verdict.reasons:
                prefix = "(info) " if reason.severity.value == "info" else ""
                layout.addWidget(_label(f"- {prefix}{reason.text}"))
            for note in Row(verdict, results).notes(names):
                layout.addWidget(_label(f"- {note}"))
        if can_upload:
            self.upload_button = QPushButton("Upload to VirusTotal...")
            self.upload_button.setToolTip(
                "VirusTotal hasn't seen this file. Uploading shares it with VirusTotal."
            )
            self.upload_button.clicked.connect(lambda: self.upload_requested.emit(indicator))
            row = QHBoxLayout()
            row.addWidget(self.upload_button)
            row.addStretch(1)
            layout.addLayout(row)
        layout.addStretch(1)
        return page

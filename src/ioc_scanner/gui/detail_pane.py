"""The detail pane: an overview tab for the selected indicator, then one tab per source with its
summary, signals, an "Open in browser" link and the raw JSON."""

from __future__ import annotations

import json
from collections.abc import Mapping

from PySide6.QtCore import Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ioc_scanner.export.common import Row
from ioc_scanner.gui import theme
from ioc_scanner.models import (
    Indicator,
    ReasonSeverity,
    SourceResult,
    SourceStatus,
    Verdict,
    VerdictLevel,
)

STATUS_LABELS: dict[SourceStatus, str] = {
    SourceStatus.OK: "found",
    SourceStatus.NOT_FOUND: "not seen",
    SourceStatus.SKIPPED_NO_KEY: "no API key",
    SourceStatus.UNSUPPORTED: "unsupported",
    SourceStatus.RATE_LIMITED: "rate limited",
    SourceStatus.QUOTA_EXHAUSTED: "quota used up",
    SourceStatus.ERROR: "error",
}


def _label(text: str, *, name: str | None = None, mono: bool = False) -> QLabel:
    label = QLabel(text)
    label.setWordWrap(True)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    if name:
        label.setObjectName(name)
    if mono:
        font = theme.mono_font()
        font.setPointSizeF(label.font().pointSizeF() + 1)
        font.setBold(True)
        label.setFont(font)
    return label


def pill(text: str, background: str, foreground: str) -> QLabel:
    label = QLabel(text)
    label.setStyleSheet(theme.pill_style(background, foreground))
    return label


def verdict_pill(level: VerdictLevel) -> QLabel:
    bg, fg = theme.active().verdict(level)
    return pill(level.label.capitalize(), bg, fg)


def status_pill(status: SourceStatus) -> QLabel:
    t = theme.active()
    if status == SourceStatus.OK:
        colours = (t.selection, t.text)
    elif status == SourceStatus.NOT_FOUND:
        colours = (t.surface_alt, t.muted)
    elif status == SourceStatus.ERROR:
        colours = (t.danger, "#FFFFFF")
    else:
        colours = t.verdict(VerdictLevel.SUSPICIOUS)
    return pill(STATUS_LABELS[status], *colours)


def _bullet(text: str, colour: str, *, muted: bool = False) -> QWidget:
    row = QWidget()
    layout = QHBoxLayout(row)
    layout.setContentsMargins(0, 2, 0, 2)
    layout.setSpacing(8)
    dot = QLabel("●")
    dot.setStyleSheet(f"color: {colour};")
    dot.setAlignment(Qt.AlignmentFlag.AlignTop)
    layout.addWidget(dot)
    label = _label(text, name="Muted" if muted else None)
    layout.addWidget(label, 1)
    return row


def _scrolling(page: QWidget) -> QScrollArea:
    area = QScrollArea()
    area.setWidget(page)
    area.setWidgetResizable(True)
    area.setFrameShape(QFrame.Shape.NoFrame)
    area.setStyleSheet("QScrollArea { background: transparent; }")
    page.setStyleSheet("background: transparent;")
    return area


class SourceTab(QWidget):
    """One source's answer for one indicator."""

    def __init__(self, result: SourceResult, display_name: str) -> None:
        super().__init__()
        self.result = result
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(8)

        head = QHBoxLayout()
        title = _label(display_name, name="Section")
        head.addWidget(title)
        head.addWidget(status_pill(result.status))
        extra = []
        if result.from_cache:
            extra.append("from cache")
        if result.queried_as:
            extra.append(f"queried as {result.queried_as}")
        if result.fetched_at:
            extra.append(f"fetched {result.fetched_at:%Y-%m-%d %H:%M} UTC")
        if extra:
            head.addWidget(_label(" · ".join(extra), name="Muted"))
        head.addStretch(1)
        self.open_button = QPushButton("Open in browser")
        self.open_button.setEnabled(bool(result.link))
        if result.link:
            self.open_button.setToolTip(result.link)
            self.open_button.clicked.connect(self._open)
        head.addWidget(self.open_button)
        layout.addLayout(head)

        summary = result.summary or result.error or ""
        if summary:
            layout.addWidget(_label(summary))

        if result.signals:
            self.signals = QTreeWidget()
            self.signals.setHeaderLabels(["Signal", "Value"])
            self.signals.setRootIsDecorated(False)
            self.signals.setAlternatingRowColors(True)
            for sig in result.signals:
                value = ", ".join(map(str, sig.value)) if isinstance(sig.value, list) else sig.value
                QTreeWidgetItem(self.signals, [sig.name, str(value)])
            self.signals.resizeColumnToContents(0)
            self.signals.setMaximumHeight(150)
            layout.addWidget(self.signals)

        layout.addWidget(_label("Raw response", name="Muted"))
        self.raw = QPlainTextEdit()
        self.raw.setReadOnly(True)
        self.raw.setFont(theme.mono_font())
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
        self.setDocumentMode(True)
        self._placeholder()

    def _placeholder(self) -> None:
        self.clear()
        hint = _label("Select an indicator to see what each source said.", name="Muted")
        hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.addTab(hint, "Details")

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
        t = theme.active()
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(6)

        head = QHBoxLayout()
        head.setSpacing(10)
        value = _label(indicator.value, mono=True)
        head.addWidget(value, 1)
        head.addWidget(pill(indicator.type.value, t.surface_alt, t.muted))
        if verdict is not None:
            head.addWidget(verdict_pill(verdict.level))
        layout.addLayout(head)

        facts = []
        if indicator.original != indicator.value:
            facts.append(f"As written: {indicator.original}")
        if indicator.derived_from:
            facts.append(f"Derived from {indicator.derived_from}")
        if verdict is not None:
            facts.append(
                f"{verdict.coverage.answered} of {verdict.coverage.applicable} source(s) answered"
            )
        if facts:
            layout.addWidget(_label("   ·   ".join(facts), name="Muted"))
        layout.addSpacing(6)

        if verdict is not None:
            if verdict.reasons:
                layout.addWidget(_label("Reasons", name="Section"))
            for reason in verdict.reasons:
                info = reason.severity == ReasonSeverity.INFO
                text = f"{reason.text} (context only)" if info else reason.text
                layout.addWidget(_bullet(text, t.severity_colour(reason.severity), muted=info))
            notes = Row(verdict, results).notes(names)
            if not verdict.reasons and not notes:
                layout.addWidget(_label("No rule matched.", name="Muted"))
            if notes:
                layout.addWidget(_label("Notes", name="Section"))
            for note in notes:
                layout.addWidget(_bullet(note, t.off, muted=True))
        if can_upload:
            layout.addSpacing(8)
            self.upload_button = QPushButton("Upload to VirusTotal...")
            self.upload_button.setObjectName("Danger")
            self.upload_button.setToolTip(
                "VirusTotal hasn't seen this file. Uploading shares it with VirusTotal."
            )
            self.upload_button.clicked.connect(lambda: self.upload_requested.emit(indicator))
            row = QHBoxLayout()
            row.addWidget(self.upload_button)
            row.addWidget(_label("VirusTotal has never seen this file.", name="Muted"))
            row.addStretch(1)
            layout.addLayout(row)
        layout.addStretch(1)
        return _scrolling(page)

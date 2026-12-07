"""The History side panel: past scans from the local database, newest first. Double-click (or
Open) loads one into the window; Clear history deletes them all, input text included."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from ioc_scanner.history import History, RunSummary
from ioc_scanner.storage import Database, SchemaTooNewError

LIST_LIMIT = 200


class HistoryPanel(QWidget):
    run_selected = Signal(str)  # run id
    cleared = Signal()

    def __init__(self, db_path: Path | None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.db_path = db_path
        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)
        self.list = QListWidget()
        self.list.setObjectName("History")
        self.list.setSpacing(1)
        self.list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.list.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.list.itemActivated.connect(self._activated)
        layout.addWidget(self.list, 1)
        self.info = QLabel()
        self.info.setObjectName("Muted")
        self.info.setWordWrap(True)
        layout.addWidget(self.info)
        buttons = QHBoxLayout()
        self.open_button = QPushButton("Open")
        self.open_button.clicked.connect(self._open_current)
        self.clear_button = QPushButton("Clear history...")
        self.clear_button.setObjectName("Danger")
        self.clear_button.clicked.connect(self.confirm_clear)
        buttons.addWidget(self.open_button)
        buttons.addStretch(1)
        buttons.addWidget(self.clear_button)
        layout.addLayout(buttons)
        self.refresh()

    def _open_db(self) -> Database | None:
        if self.db_path is None or not self.db_path.exists():
            return None
        return Database(self.db_path)

    def refresh(self) -> None:
        self.list.clear()
        runs: list[RunSummary] = []
        total = 0
        if self.db_path is None:
            self.info.setText("History is off (no database).")
        else:
            try:
                db = self._open_db()
            except SchemaTooNewError as exc:
                self.info.setText(str(exc))
                db = None
            if db is not None:
                try:
                    history = History(db)
                    runs = history.list(limit=LIST_LIMIT)
                    total = history.count()
                finally:
                    db.close()
            self.info.setText(
                f"{total} saved scan(s), input text included." if total else "No saved scans."
            )
        for r in runs:
            when = r.created_at.astimezone().strftime("%d %b %Y, %H:%M")
            item = QListWidgetItem(f"{when} · {r.indicator_count} indicator(s)\n{r.tally_text()}")
            item.setToolTip(r.preview or "(no text: hashed files only)")
            item.setData(Qt.ItemDataRole.UserRole, r.id)
            self.list.addItem(item)
        has_runs = bool(runs)
        self.open_button.setEnabled(has_runs)
        self.clear_button.setEnabled(has_runs)

    def _activated(self, item: QListWidgetItem) -> None:
        self.run_selected.emit(item.data(Qt.ItemDataRole.UserRole))

    def _open_current(self) -> None:
        item = self.list.currentItem()
        if item is not None:
            self._activated(item)

    def confirm_clear(self) -> None:
        answer = QMessageBox.question(
            self,
            "Clear history",
            "Delete every saved scan, including the text you scanned? The lookup cache is kept. "
            "This can't be undone.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer == QMessageBox.StandardButton.Yes:
            self.clear_all()

    def clear_all(self) -> int:
        db = self._open_db()
        deleted = 0
        if db is not None:
            try:
                deleted = History(db).clear()
            finally:
                db.close()
        self.refresh()
        self.cleared.emit()
        return deleted

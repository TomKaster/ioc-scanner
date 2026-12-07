"""The main window: paste box and file drop, source chips, the live results table, the detail
pane, exports, the History panel and the status bar."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import cast

import httpx
from PySide6.QtCore import QItemSelection, Qt, Signal
from PySide6.QtGui import QAction, QCloseEvent, QDragEnterEvent, QDropEvent, QGuiApplication
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QDockWidget,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from ioc_triage.config import load_settings
from ioc_triage.engine.cache import Cache
from ioc_triage.export import render as render_export
from ioc_triage.gui.detail_pane import DetailPane
from ioc_triage.gui.history_panel import HistoryPanel
from ioc_triage.gui.results_model import (
    COL_INDICATOR,
    COL_REASON,
    COL_SOURCES,
    COL_TYPE,
    COL_VERDICT,
    ResultsModel,
)
from ioc_triage.gui.settings_dialog import SettingsDialog
from ioc_triage.gui.upload_dialog import UploadDialog
from ioc_triage.gui.worker import (
    ScanJob,
    ScanOutcome,
    ScanPlan,
    ScanThread,
    SourcesFactory,
    UploadThread,
)
from ioc_triage.hashing import FileHashes, human_size
from ioc_triage.history import History, HistoryError
from ioc_triage.models import Indicator, IndicatorType, Run, SourceResult, SourceStatus
from ioc_triage.sources.base import SourceOptions
from ioc_triage.sources.registry import available_sources, build_sources
from ioc_triage.sources.virustotal import VirusTotal
from ioc_triage.storage import Database, SchemaTooNewError, default_db_path
from ioc_triage.verdict import RulesError, load_rules

_DEFAULT = object()


class PasteBox(QPlainTextEdit):
    """Paste or type alert text. Dropping local files adds them for hashing (never uploads)."""

    files_dropped = Signal(list)  # list[Path]

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setPlaceholderText(
            "Paste an alert, email headers or a log snippet, then Scan.\n"
            "Drop files here to hash them locally (they are not uploaded)."
        )

    @staticmethod
    def _local_files(event: QDragEnterEvent | QDropEvent) -> list[Path]:
        mime = event.mimeData()
        if not mime.hasUrls():
            return []
        urls = mime.urls()
        if not urls or not all(u.isLocalFile() for u in urls):
            return []
        return [Path(u.toLocalFile()) for u in urls if Path(u.toLocalFile()).is_file()]

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if self._local_files(event):
            event.acceptProposedAction()
        else:
            super().dragEnterEvent(event)

    def dragMoveEvent(self, event: QDragEnterEvent) -> None:  # type: ignore[override]
        if self._local_files(event):
            event.acceptProposedAction()
        else:
            super().dragMoveEvent(event)

    def dropEvent(self, event: QDropEvent) -> None:
        files = self._local_files(event)
        if files:
            event.acceptProposedAction()
            self.files_dropped.emit(files)
        else:
            super().dropEvent(event)


def source_chips(keys: Mapping[str, str | None]) -> list[tuple[str, bool]]:
    """(chip text, usable) per source, e.g. ("VirusTotal ✓", True) or ("AbuseIPDB: no key",
    False). Sources are built with no HTTP client: only their key handling is asked."""
    chips: list[tuple[str, bool]] = []
    for cls in available_sources():
        key = keys.get(cls.key_setting) if cls.key_setting else None
        source = cls(cast(httpx.AsyncClient, None), key, SourceOptions())
        if not source.enabled():
            chips.append((f"{cls.display_name}: no key", False))
        elif cls.key_setting and not key:
            chips.append((f"{cls.display_name} ✓ (keyless)", True))
        else:
            chips.append((f"{cls.display_name} ✓", True))
    return chips


class MainWindow(QMainWindow):
    def __init__(
        self,
        *,
        sources_factory: SourcesFactory | None = None,
        db_path: Path | object | None = _DEFAULT,
    ) -> None:
        super().__init__()
        self.setWindowTitle("IOC Triage Workbench")
        self.resize(1200, 820)
        self._sources_factory = sources_factory
        self.db_path: Path | None = (
            default_db_path() if db_path is _DEFAULT else cast(Path | None, db_path)
        )
        self.files: list[Path] = []
        self.scan_thread: ScanThread | None = None
        self.upload_thread: UploadThread | None = None
        self.current_run: Run | None = None
        self.current_names: dict[str, str] = {}
        self.current_files: dict[str, FileHashes] = {}
        self.last_outcome: ScanOutcome | None = None

        self.model = ResultsModel(self)
        self._build_ui()
        self._build_menu()
        self.refresh_chips()
        self.refresh_quota()
        self._update_buttons()

    # --- layout -------------------------------------------------------------------------

    def _build_ui(self) -> None:
        central = QWidget()
        layout = QVBoxLayout(central)

        self.paste = PasteBox()
        self.paste.setMaximumHeight(170)
        self.paste.files_dropped.connect(self.add_files)
        self.paste.textChanged.connect(self._update_buttons)
        layout.addWidget(self.paste)

        row = QHBoxLayout()
        self.files_label = QLabel()
        row.addWidget(self.files_label, 1)
        self.add_files_button = QPushButton("Add files...")
        self.add_files_button.clicked.connect(self._choose_files)
        row.addWidget(self.add_files_button)
        self.clear_files_button = QPushButton("Clear files")
        self.clear_files_button.clicked.connect(self.clear_files)
        row.addWidget(self.clear_files_button)
        self.full_urls = QCheckBox("Send full URLs")
        self.full_urls.setToolTip(
            "Send URLs with their query string and fragment. Off: they are stripped first."
        )
        self.full_urls.setChecked(load_settings().full_urls)
        row.addWidget(self.full_urls)
        self.scan_button = QPushButton("Scan")
        self.scan_button.setDefault(True)
        self.scan_button.clicked.connect(self.start_scan)
        row.addWidget(self.scan_button)
        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.clicked.connect(self.cancel_scan)
        row.addWidget(self.cancel_button)
        layout.addLayout(row)

        self.chips_row = QHBoxLayout()
        layout.addLayout(self.chips_row)

        exports = QHBoxLayout()
        self.copy_md_button = QPushButton("Copy Markdown")
        self.copy_md_button.setToolTip("Ticket-ready Markdown, defanged, to the clipboard")
        self.copy_md_button.clicked.connect(self.copy_markdown)
        self.save_csv_button = QPushButton("Save CSV...")
        self.save_csv_button.clicked.connect(lambda: self.save_export("csv"))
        self.save_json_button = QPushButton("Save JSON...")
        self.save_json_button.clicked.connect(lambda: self.save_export("json"))
        self.summary_label = QLabel()
        exports.addWidget(self.summary_label, 1)
        for button in (self.copy_md_button, self.save_csv_button, self.save_json_button):
            exports.addWidget(button)
        layout.addLayout(exports)

        splitter = QSplitter(Qt.Orientation.Vertical)
        self.table = QTableView()
        self.table.setModel(self.model)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(COL_REASON, QHeaderView.ResizeMode.Stretch)
        # Fixed starting widths: ResizeToContents is measured while the table is still empty.
        for col, width in (
            (COL_INDICATOR, 360),
            (COL_TYPE, 70),
            (COL_VERDICT, 130),
            (COL_SOURCES, 120),
        ):
            self.table.setColumnWidth(col, width)
        self.table.selectionModel().selectionChanged.connect(self._selection_changed)
        splitter.addWidget(self.table)
        self.detail = DetailPane()
        self.detail.upload_requested.connect(self.request_upload)
        splitter.addWidget(self.detail)
        splitter.setSizes([420, 300])
        layout.addWidget(splitter, 1)
        self.setCentralWidget(central)

        self.history = HistoryPanel(self.db_path)
        self.history.run_selected.connect(self.load_history_run)
        self.history_dock = QDockWidget("History", self)
        self.history_dock.setObjectName("history")
        self.history_dock.setWidget(self.history)
        self.addDockWidget(Qt.DockWidgetArea.LeftDockWidgetArea, self.history_dock)

        self.quota_label = QLabel()
        self.queued_label = QLabel()
        self.statusBar().addPermanentWidget(self.queued_label)
        self.statusBar().addPermanentWidget(self.quota_label)
        self._update_files_label()

    def _build_menu(self) -> None:
        file_menu = self.menuBar().addMenu("&File")
        add = QAction("Add files to hash...", self)
        add.triggered.connect(self._choose_files)
        file_menu.addAction(add)
        file_menu.addSeparator()
        for label, fmt in (("Save CSV...", "csv"), ("Save JSON...", "json")):
            action = QAction(label, self)
            action.triggered.connect(lambda _=False, f=fmt: self.save_export(f))
            file_menu.addAction(action)
        file_menu.addSeparator()
        quit_action = QAction("Quit", self)
        quit_action.triggered.connect(self.close)
        file_menu.addAction(quit_action)
        edit_menu = self.menuBar().addMenu("&Edit")
        settings = QAction("Settings...", self)
        settings.triggered.connect(self.open_settings)
        edit_menu.addAction(settings)
        view_menu = self.menuBar().addMenu("&View")
        view_menu.addAction(self.history_dock.toggleViewAction())

    # --- source chips and status bar ---------------------------------------------------

    def refresh_chips(self) -> None:
        while self.chips_row.count():
            item = self.chips_row.takeAt(0)
            widget = item.widget() if item is not None else None
            if widget is not None:
                widget.deleteLater()
        keys = load_settings().keys()
        for text, usable in source_chips(keys):
            chip = QLabel(text)
            colour = "#2e7d32" if usable else "#9e9e9e"
            chip.setStyleSheet(
                f"QLabel {{ border: 1px solid {colour}; color: {colour}; border-radius: 9px;"
                " padding: 1px 8px; }"
            )
            self.chips_row.addWidget(chip)
        self.chips_row.addStretch(1)

    def refresh_quota(self) -> None:
        used: int | None = None
        if self.db_path is not None and self.db_path.exists():
            try:
                db = Database(self.db_path)
            except SchemaTooNewError:
                db = None
            if db is not None:
                try:
                    used = Cache(db).quota_used_now(VirusTotal.name)
                finally:
                    db.close()
        limit = VirusTotal.rate.per_day
        self.quota_label.setText(f"VirusTotal quota today: {used or 0}/{limit} (UTC day)")

    def _update_queued(self) -> None:
        pending = self.model.pending_total() if self.scan_thread is not None else 0
        self.queued_label.setText(f"Queued lookups: {pending}")

    def _update_buttons(self) -> None:
        scanning = self.scan_thread is not None
        has_input = bool(self.paste.toPlainText().strip() or self.files)
        self.scan_button.setEnabled(not scanning and has_input)
        self.cancel_button.setEnabled(scanning)
        for widget in (self.add_files_button, self.full_urls, self.paste):
            widget.setEnabled(not scanning)
        self.clear_files_button.setEnabled(not scanning and bool(self.files))
        has_run = self.current_run is not None and not scanning
        for button in (self.copy_md_button, self.save_csv_button, self.save_json_button):
            button.setEnabled(has_run)
        self._update_queued()

    # --- files ----------------------------------------------------------------------------

    def _choose_files(self) -> None:
        paths, _ = QFileDialog.getOpenFileNames(self, "Files to hash (not uploaded)")
        if paths:
            self.add_files([Path(p) for p in paths])

    def add_files(self, paths: list[Path]) -> None:
        for path in paths:
            if path not in self.files:
                self.files.append(path)
        self._update_files_label()
        self._update_buttons()

    def clear_files(self) -> None:
        self.files = []
        self._update_files_label()
        self._update_buttons()

    def _update_files_label(self) -> None:
        if not self.files:
            self.files_label.setText("No files to hash. Drop files on the text box to add them.")
            self.files_label.setToolTip("")
            return
        names = ", ".join(p.name for p in self.files)
        self.files_label.setText(f"Files to hash ({len(self.files)}): {names}")
        self.files_label.setToolTip("\n".join(str(p) for p in self.files))

    # --- scanning -------------------------------------------------------------------------

    def _make_factory(self) -> SourcesFactory:
        if self._sources_factory is not None:
            return self._sources_factory
        keys = load_settings().keys()
        options = SourceOptions(full_urls=self.full_urls.isChecked())
        return lambda client: build_sources(client, keys, options=options)

    def start_scan(self) -> None:
        if self.scan_thread is not None:
            return
        text = self.paste.toPlainText()
        if not text.strip() and not self.files:
            return
        settings = load_settings()
        try:
            rules = load_rules(settings.rules_file)
        except RulesError as exc:
            QMessageBox.warning(self, "Rules file", str(exc))
            return
        allowlist: list[str] = []
        if settings.allowlist_file is not None:
            try:
                allowlist = settings.allowlist_file.read_text(encoding="utf-8-sig").splitlines()
            except OSError as exc:
                QMessageBox.warning(
                    self, "Allowlist", f"Cannot read {settings.allowlist_file}: {exc.strerror}"
                )
                return
        job = ScanJob(
            text=text,
            rules=rules,
            sources_factory=self._make_factory(),
            files=list(self.files),
            allowlist=allowlist,
            db_path=self.db_path,
        )
        self.current_run = None
        self.current_files = {}
        self.model.clear()
        self.detail.show_nothing()
        self.rules = rules
        thread = ScanThread(job, self)
        thread.planned.connect(self._on_planned)
        thread.result.connect(self._on_result)
        thread.done.connect(self._on_done)
        thread.finished.connect(thread.deleteLater)
        self.scan_thread = thread
        self.statusBar().showMessage("Extracting indicators...")
        self._update_buttons()
        thread.start()

    def cancel_scan(self) -> None:
        if self.scan_thread is not None:
            self.scan_thread.cancel()
            self.statusBar().showMessage("Cancelling...")
            self.cancel_button.setEnabled(False)

    def _on_planned(self, plan: ScanPlan) -> None:
        self.current_files = {fh.sha256: fh for fh in plan.files}
        self.model.start(plan.indicators, plan.names, self.rules, plan.expected)
        if plan.indicators:
            self.statusBar().showMessage(
                f"{len(plan.indicators)} indicator(s), {plan.total} lookup(s)"
            )
        else:
            self.statusBar().showMessage("No indicators found.")
        if self.model.rowCount() and not self.table.selectionModel().hasSelection():
            self.table.selectRow(0)
        self._update_queued()

    def _on_result(self, result: SourceResult) -> None:
        self.model.add_result(result)
        self._update_queued()
        row = self._selected_row()
        if row is not None and self.model.indicator_at(row).key == result.indicator.key:
            self._show_row(row)

    def _on_done(self, outcome: ScanOutcome) -> None:
        self.scan_thread = None
        self.last_outcome = outcome
        if outcome.error:
            self.statusBar().showMessage("Scan failed.")
            self.model.mark_finished()
            QMessageBox.warning(self, "Scan failed", outcome.error)
        elif outcome.run is not None:
            self.current_run = outcome.run
            self.current_names = outcome.names
            selected = self._selected_key()
            if outcome.cancelled:
                self.model.mark_finished()
            else:
                self.model.set_run(outcome.run, outcome.names)
            self._reselect(selected)
            msg = (
                "Cancelled; partial results shown (not saved to history)."
                if (outcome.cancelled)
                else f"Done: {self._tally(outcome.run)}"
            )
            self.statusBar().showMessage(msg)
            self.summary_label.setText(self._tally(outcome.run))
            if outcome.saved:
                self.history.refresh()
        else:
            self.model.mark_finished()
            self.statusBar().showMessage("Cancelled.")
        self.refresh_quota()
        self._update_buttons()

    @staticmethod
    def _tally(run: Run) -> str:
        from ioc_triage.export.common import tally

        return tally(run)

    # --- selection and details ---------------------------------------------------------

    def _selected_row(self) -> int | None:
        rows = self.table.selectionModel().selectedRows()
        return rows[0].row() if rows else None

    def _selected_key(self) -> tuple[IndicatorType, str] | None:
        row = self._selected_row()
        return self.model.indicator_at(row).key if row is not None else None

    def _reselect(self, key: tuple[IndicatorType, str] | None) -> None:
        row = self.model.row_of(key) if key is not None else None
        if row is None and self.model.rowCount():
            row = 0
        if row is not None:
            self.table.selectRow(row)
            self._show_row(row)

    def _selection_changed(self, _selected: QItemSelection, _deselected: QItemSelection) -> None:
        row = self._selected_row()
        if row is None:
            self.detail.show_nothing()
        else:
            self._show_row(row)

    def _show_row(self, row: int) -> None:
        indicator = self.model.indicator_at(row)
        results = self.model.results_at(row)
        self.detail.show_indicator(
            indicator,
            self.model.verdict_at(row),
            results,
            self.model.names,
            can_upload=self._can_upload(indicator, results),
        )

    def _can_upload(self, indicator: Indicator, results: list[SourceResult]) -> bool:
        """Decision 4: only a file dropped in this scan, only after VirusTotal said not found."""
        if self.scan_thread is not None or self.upload_thread is not None:
            return False
        if indicator.type != IndicatorType.SHA256 or indicator.value not in self.current_files:
            return False
        if not load_settings().keys().get(VirusTotal.key_setting or ""):
            return False
        return any(
            r.source == VirusTotal.name and r.status == SourceStatus.NOT_FOUND for r in results
        )

    # --- upload ---------------------------------------------------------------------------

    def request_upload(self, indicator: Indicator) -> None:
        fh = self.current_files.get(indicator.value)
        row = self.model.row_of(indicator.key)
        if fh is None or row is None or not self._can_upload(indicator, self.model.results_at(row)):
            return
        dialog = UploadDialog(fh, self)
        if dialog.exec() != UploadDialog.DialogCode.Accepted:
            self.statusBar().showMessage(f"Upload of {fh.path.name} skipped.")
            return
        self.start_upload(fh)

    def start_upload(self, fh: FileHashes) -> None:
        key = load_settings().keys().get(VirusTotal.key_setting or "")
        if not key:
            return
        thread = UploadThread(fh, key, self.db_path, self)
        thread.waiting.connect(
            lambda s: self.statusBar().showMessage(
                f"VirusTotal rate limit; waiting {s:.0f} s before retrying."
            )
        )
        thread.succeeded.connect(lambda analysis: self._upload_done(fh, analysis, None))
        thread.failed.connect(lambda error: self._upload_done(fh, None, error))
        thread.finished.connect(thread.deleteLater)
        self.upload_thread = thread
        self.statusBar().showMessage(f"Uploading {fh.path.name} ({human_size(fh.size)})...")
        thread.start()
        self._refresh_detail()

    def _upload_done(self, fh: FileHashes, analysis: str | None, error: str | None) -> None:
        self.upload_thread = None
        self.refresh_quota()
        if error is not None:
            self.statusBar().showMessage(f"Upload of {fh.path.name} failed.")
            QMessageBox.warning(self, "Upload failed", f"Upload of {fh.path.name} failed: {error}")
        else:
            self.statusBar().showMessage(f"Uploaded {fh.path.name}.")
            QMessageBox.information(
                self,
                "Uploaded",
                f"Uploaded {fh.path.name} (analysis {analysis}).\n\nAnalysis usually takes a few "
                "minutes; then scan the file again.\n\n"
                f"https://www.virustotal.com/gui/file/{fh.sha256}",
            )
        self._refresh_detail()

    def _refresh_detail(self) -> None:
        row = self._selected_row()
        if row is not None:
            self._show_row(row)

    # --- exports --------------------------------------------------------------------------

    def copy_markdown(self) -> None:
        if self.current_run is None:
            return
        QGuiApplication.clipboard().setText(
            render_export(self.current_run, "md", self.current_names)
        )
        self.statusBar().showMessage("Markdown copied to the clipboard.", 5000)

    def save_export(self, fmt: str, path: Path | None = None) -> Path | None:
        if self.current_run is None:
            return None
        if path is None:
            caption = f"Save {fmt.upper()}"
            stamp = self.current_run.created_at.strftime("%Y%m%d-%H%M")
            name, _ = QFileDialog.getSaveFileName(
                self, caption, f"ioc-triage-{stamp}.{fmt}", f"{fmt.upper()} files (*.{fmt})"
            )
            if not name:
                return None
            path = Path(name)
        content = render_export(self.current_run, fmt, self.current_names)
        try:
            # utf-8-sig for CSV so Excel reads non-ASCII correctly (as the CLI does).
            path.write_text(content, encoding="utf-8-sig" if fmt == "csv" else "utf-8", newline="")
        except OSError as exc:
            QMessageBox.warning(self, "Save failed", f"Cannot write {path}: {exc.strerror}")
            return None
        self.statusBar().showMessage(f"Wrote {fmt} to {path}", 5000)
        return path

    # --- history and settings ---------------------------------------------------------

    def load_history_run(self, run_id: str) -> None:
        if self.scan_thread is not None or self.db_path is None:
            return
        try:
            db = Database(self.db_path)
        except SchemaTooNewError as exc:
            QMessageBox.warning(self, "History", str(exc))
            return
        try:
            stored = History(db).load(run_id)
        except HistoryError as exc:
            QMessageBox.warning(self, "History", str(exc))
            return
        finally:
            db.close()
        if stored is None:
            self.history.refresh()
            return
        self.current_run = stored.run
        self.current_names = stored.names
        self.current_files = {}  # the files themselves aren't kept: no upload from history
        self.model.set_run(stored.run, stored.names)
        self.paste.setPlainText(stored.input_text)
        self.clear_files()
        when = stored.run.created_at.astimezone().strftime("%Y-%m-%d %H:%M")
        self.summary_label.setText(f"Saved scan from {when}: {self._tally(stored.run)}")
        self.statusBar().showMessage(f"Loaded the scan from {when}.")
        self._reselect(None)
        self._update_buttons()

    def open_settings(self) -> None:
        dialog = SettingsDialog(self)
        if dialog.exec() == SettingsDialog.DialogCode.Accepted:
            self.full_urls.setChecked(load_settings().full_urls)
            self.refresh_chips()
            self._refresh_detail()

    # --- closing --------------------------------------------------------------------------

    def closeEvent(self, event: QCloseEvent) -> None:
        if self.upload_thread is not None:
            answer = QMessageBox.question(
                self,
                "Upload running",
                "An upload is still running. Quit anyway? (It may or may not reach VirusTotal.)",
            )
            if answer != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
        for thread in (self.scan_thread, self.upload_thread):
            if thread is not None:
                if isinstance(thread, ScanThread):
                    thread.cancel()
                thread.wait(5000)
        event.accept()

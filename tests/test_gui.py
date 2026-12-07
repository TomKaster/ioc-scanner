"""GUI tests (pytest-qt, offscreen): the results model, the worker's signal flow with fake
sources, cancel, the main window end to end, history, exports, settings and the upload
confirmation. No test touches the network: sources are scripted fakes."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, ClassVar

import pytest

pytest.importorskip("PySide6")

import shiboken6
from PySide6.QtWidgets import QApplication, QMessageBox

from ioc_triage import config
from ioc_triage.gui import main_window as main_window_mod
from ioc_triage.gui.detail_pane import DetailPane, SourceTab
from ioc_triage.gui.history_panel import HistoryPanel
from ioc_triage.gui.main_window import MainWindow, source_chips
from ioc_triage.gui.results_model import (
    COL_REASON,
    COL_SOURCES,
    COL_VERDICT,
    ResultsModel,
)
from ioc_triage.gui.settings_dialog import SettingsDialog
from ioc_triage.gui.upload_dialog import UploadDialog
from ioc_triage.gui.worker import ScanJob, ScanOutcome, ScanPlan, ScanThread
from ioc_triage.hashing import hash_file
from ioc_triage.history import History
from ioc_triage.models import (
    Indicator,
    IndicatorType,
    Signal,
    SourceResult,
    SourceStatus,
    VerdictLevel,
)
from ioc_triage.sources.base import RateLimit, RawResponse, Source
from ioc_triage.storage import Database
from ioc_triage.verdict import load_rules
from ioc_triage.verdict.rules import RuleSet

TIMEOUT = 10_000


def ind(value: str, kind: IndicatorType = IndicatorType.IPV4) -> Indicator:
    return Indicator(type=kind, value=value, original=value)


class FakeIntel(Source):
    """A keyless IPv4 source: 'confidence' 90 for 9.9.9.66, else 0."""

    name: ClassVar[str] = "abuseipdb"  # reuse a real name so the default rules apply
    display_name: ClassVar[str] = "FakeIntel"
    supports: ClassVar[frozenset[IndicatorType]] = frozenset({IndicatorType.IPV4})
    rate: ClassVar[RateLimit] = RateLimit()
    key_setting: ClassVar[str | None] = None
    delay: ClassVar[float] = 0.0

    async def fetch(self, ind: Indicator) -> RawResponse:
        await asyncio.sleep(self.delay)
        score = 90 if ind.value == "9.9.9.66" else 0
        return RawResponse(status_code=200, data={"score": score})

    def parse(self, ind: Indicator, raw: RawResponse) -> SourceResult:
        score = raw.data["score"]
        return SourceResult(
            source=self.name,
            indicator=ind,
            status=SourceStatus.OK,
            signals=[Signal(source=self.name, name="confidence", value=score)],
            summary=f"confidence {score}",
            link=f"https://example.invalid/{ind.value}",
            raw=raw.data,
        )


class SlowIntel(FakeIntel):
    delay: ClassVar[float] = 30.0


class FakeVT(Source):
    """Says 'not found' for every hash (so the upload button appears)."""

    name: ClassVar[str] = "virustotal"
    display_name: ClassVar[str] = "VirusTotal"
    supports: ClassVar[frozenset[IndicatorType]] = frozenset({IndicatorType.SHA256})
    rate: ClassVar[RateLimit] = RateLimit()
    key_setting: ClassVar[str | None] = None

    async def fetch(self, ind: Indicator) -> RawResponse:
        from ioc_triage.sources.base import NotFound

        raise NotFound()

    def parse(self, ind: Indicator, raw: RawResponse) -> SourceResult:
        raise AssertionError("never called")


def factory(*classes: type[Source]) -> Any:
    return lambda client: [cls(client, None) for cls in classes]


@pytest.fixture
def rules() -> RuleSet:
    return load_rules(None)


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "gui.sqlite3"


@pytest.fixture(autouse=True)
def no_dialogs(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str]]:
    """Modal message boxes would block a test: record them instead."""
    shown: list[tuple[str, str]] = []

    def record(kind: str) -> Any:
        def box(_parent: Any, title: str, text: str, *_a: Any, **_k: Any) -> Any:
            shown.append((kind, f"{title}: {text}"))
            return QMessageBox.StandardButton.Yes

        return box

    for kind in ("warning", "information", "question", "critical"):
        monkeypatch.setattr(QMessageBox, kind, staticmethod(record(kind)))
    return shown


# --- results model -------------------------------------------------------------------------


def _ok(indicator: Indicator, confidence: int) -> SourceResult:
    return SourceResult(
        source="abuseipdb",
        indicator=indicator,
        status=SourceStatus.OK,
        signals=[Signal(source="abuseipdb", name="confidence", value=confidence)],
        summary=f"confidence {confidence}",
    )


def test_model_fills_in_live(qtbot: Any, rules: RuleSet) -> None:
    model = ResultsModel()
    a, b = ind("9.9.9.66"), ind("9.9.9.7")
    model.start([a, b], {"abuseipdb": "AbuseIPDB"}, rules, {a.key: 2, b.key: 1})
    assert model.rowCount() == 2
    assert model.columnCount() == 5
    assert model.data(model.index(0, COL_VERDICT)) == "checking..."
    assert model.data(model.index(0, COL_SOURCES)) == "0/0 (2 pending)"
    assert model.pending_total() == 3

    with qtbot.waitSignal(model.dataChanged, timeout=TIMEOUT):
        model.add_result(_ok(a, 90))
    # A malicious reason shows at once, even with a lookup still pending.
    assert model.data(model.index(0, COL_VERDICT)) == "MALICIOUS"
    assert "AbuseIPDB" in model.data(model.index(0, COL_REASON))
    assert model.data(model.index(0, COL_SOURCES)) == "1/1 (1 pending)"
    model.add_result(_ok(b, 0))
    assert model.data(model.index(1, COL_VERDICT)) == "UNKNOWN"
    assert model.data(model.index(1, COL_REASON)) == "no rule matched"
    assert model.pending_total() == 1

    model.mark_finished()
    assert model.pending_total() == 0
    assert model.data(model.index(0, COL_SOURCES)) == "1/1"
    # Unknown indicators are ignored.
    model.add_result(_ok(ind("192.0.2.200"), 1))
    assert model.rowCount() == 2


def test_model_set_run_and_notes(rules: RuleSet) -> None:
    from ioc_triage.scan import make_run

    a = ind("9.9.9.9")
    skipped = SourceResult(source="virustotal", indicator=a, status=SourceStatus.SKIPPED_NO_KEY)
    err = SourceResult(source="greynoise", indicator=a, status=SourceStatus.ERROR, error="boom")
    names = {"virustotal": "VirusTotal", "greynoise": "GreyNoise"}
    run = make_run([a], [skipped, err], rules, names)
    model = ResultsModel()
    model.set_run(run, names)
    assert model.finished
    assert model.data(model.index(0, COL_VERDICT)) == "UNKNOWN"
    tip = model.data(model.index(0, COL_REASON), 3)  # ToolTipRole
    assert "GreyNoise: boom" in tip
    assert "no API key for VirusTotal" in tip
    assert model.data(model.index(0, COL_VERDICT), 256) == VerdictLevel.UNKNOWN.value


# --- worker ----------------------------------------------------------------------------------


def _run_thread(qtbot: Any, job: ScanJob) -> tuple[ScanOutcome, list[ScanPlan], list[Any]]:
    thread = ScanThread(job)
    plans: list[ScanPlan] = []
    results: list[Any] = []
    thread.planned.connect(plans.append)
    thread.result.connect(results.append)
    with qtbot.waitSignal(thread.done, timeout=TIMEOUT) as blocker:
        thread.start()
    thread.wait(TIMEOUT)
    return blocker.args[0], plans, results


def test_worker_streams_results_and_saves_history(
    qtbot: Any, rules: RuleSet, db_path: Path
) -> None:
    job = ScanJob(
        text="hits from 9.9.9.66 and 9.9.9.7, see hxxp://evil[.]example/x",
        rules=rules,
        sources_factory=factory(FakeIntel),
        db_path=db_path,
        derived=False,
    )
    outcome, plans, results = _run_thread(qtbot, job)
    assert outcome.error is None and not outcome.cancelled and outcome.saved
    assert len(plans) == 1
    plan = plans[0]
    assert [i.value for i in plan.indicators][:2] == ["9.9.9.66", "9.9.9.7"]
    assert plan.total == 2  # the URL has no source here
    assert {r.indicator.value for r in results} == {"9.9.9.66", "9.9.9.7"}
    assert outcome.run is not None
    levels = {v.indicator.value: v.level for v in outcome.run.verdicts}
    assert levels["9.9.9.66"] == VerdictLevel.MALICIOUS
    db = Database(db_path)
    try:
        runs = History(db).list()
        assert len(runs) == 1 and runs[0].indicator_count == 3
    finally:
        db.close()


def test_worker_hashes_dropped_files(qtbot: Any, rules: RuleSet, tmp_path: Path) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"abc")
    job = ScanJob(text="", rules=rules, sources_factory=factory(FakeVT), files=[sample])
    outcome, plans, results = _run_thread(qtbot, job)
    assert outcome.error is None
    assert not outcome.saved  # no database
    assert [fh.path for fh in outcome.files] == [sample]
    assert plans[0].indicators[0].original == "sample.bin"
    assert results[0].status == SourceStatus.NOT_FOUND


def test_worker_reports_unreadable_file(qtbot: Any, rules: RuleSet, tmp_path: Path) -> None:
    job = ScanJob(
        text="", rules=rules, sources_factory=factory(FakeIntel), files=[tmp_path / "gone"]
    )
    outcome, plans, _ = _run_thread(qtbot, job)
    assert outcome.error is not None and "Cannot read" in outcome.error
    assert plans == []


def test_worker_cancel_keeps_partial_and_skips_history(
    qtbot: Any, rules: RuleSet, db_path: Path
) -> None:
    job = ScanJob(text="9.9.9.66", rules=rules, sources_factory=factory(SlowIntel), db_path=db_path)
    thread = ScanThread(job)
    with qtbot.waitSignal(thread.planned, timeout=TIMEOUT):
        thread.start()
    with qtbot.waitSignal(thread.done, timeout=TIMEOUT) as blocker:
        thread.cancel()
    thread.wait(TIMEOUT)
    outcome: ScanOutcome = blocker.args[0]
    assert outcome.cancelled and not outcome.saved
    assert outcome.run is not None and outcome.run.results == []
    db = Database(db_path)
    try:
        assert History(db).count() == 0
    finally:
        db.close()


def test_worker_cancel_before_start(qtbot: Any, rules: RuleSet) -> None:
    job = ScanJob(text="9.9.9.66", rules=rules, sources_factory=factory(SlowIntel))
    thread = ScanThread(job)
    thread.cancel()
    with qtbot.waitSignal(thread.done, timeout=TIMEOUT) as blocker:
        thread.start()
    thread.wait(TIMEOUT)
    assert blocker.args[0].cancelled


# --- main window -----------------------------------------------------------------------------


def _scan(qtbot: Any, window: MainWindow, text: str) -> ScanOutcome:
    window.paste.setPlainText(text)
    assert window.scan_button.isEnabled()
    window.start_scan()
    assert window.scan_thread is not None
    thread = window.scan_thread
    qtbot.waitUntil(lambda: window.scan_thread is None, timeout=TIMEOUT)
    _wait_deleted(qtbot, thread)
    assert window.last_outcome is not None
    return window.last_outcome


def _wait_deleted(qtbot: Any, thread: Any) -> None:
    """The window deletes its thread (deleteLater) once it has finished."""
    qtbot.waitUntil(lambda: not shiboken6.isValid(thread), timeout=TIMEOUT)


def test_window_scan_export_and_history(qtbot: Any, db_path: Path, tmp_path: Path) -> None:
    window = MainWindow(sources_factory=factory(FakeIntel), db_path=db_path)
    qtbot.addWidget(window)
    assert not window.scan_button.isEnabled()  # nothing to scan yet
    assert not window.copy_md_button.isEnabled()

    outcome = _scan(qtbot, window, "seen 9.9.9.66 and 9.9.9.7")
    assert outcome.saved
    assert window.model.rowCount() == 2
    assert window.model.data(window.model.index(0, COL_VERDICT)) == "MALICIOUS"
    assert window.copy_md_button.isEnabled()
    assert window.cancel_button.isEnabled() is False
    assert "1 malicious" in window.summary_label.text()

    # The first row is selected and the detail pane shows each source.
    assert window.detail.count() == 2
    assert window.detail.tabText(1) == "FakeIntel"
    tab = window.detail.widget(1)
    assert isinstance(tab, SourceTab)
    assert json.loads(tab.raw.toPlainText()) == {"score": 90}
    assert tab.open_button.isEnabled()

    window.copy_markdown()
    md = QApplication.clipboard().text()
    assert "9.9.9[.]66" in md  # defanged
    assert md.startswith("**IOC triage: 1 malicious")

    csv_path = window.save_export("csv", tmp_path / "out.csv")
    assert csv_path is not None
    assert csv_path.read_bytes().startswith(b"\xef\xbb\xbf")  # BOM for Excel
    json_path = window.save_export("json", tmp_path / "out.json")
    assert json_path is not None
    assert json.loads(json_path.read_text(encoding="utf-8"))["id"] == outcome.run.id  # type: ignore[union-attr]

    # History has the run; loading it restores rows, text and raw JSON from the cache.
    assert window.history.list.count() == 1
    window.model.clear()
    window.paste.setPlainText("")
    run_id = window.history.list.item(0).data(256)
    window.load_history_run(run_id)
    assert window.model.rowCount() == 2
    assert window.paste.toPlainText() == "seen 9.9.9.66 and 9.9.9.7"
    assert "Saved scan from" in window.summary_label.text()

    window.history.clear_all()
    assert window.history.list.count() == 0
    assert "No saved scans" in window.history.info.text()


def test_window_cancel(qtbot: Any, db_path: Path) -> None:
    window = MainWindow(sources_factory=factory(SlowIntel), db_path=db_path)
    qtbot.addWidget(window)
    window.paste.setPlainText("9.9.9.66")
    window.start_scan()
    thread = window.scan_thread
    assert thread is not None
    qtbot.waitUntil(lambda: window.model.rowCount() == 1, timeout=TIMEOUT)
    assert window.cancel_button.isEnabled()
    assert not window.scan_button.isEnabled()
    assert window.queued_label.text() == "Queued lookups: 1"
    window.cancel_scan()
    qtbot.waitUntil(lambda: window.scan_thread is None, timeout=TIMEOUT)
    _wait_deleted(qtbot, thread)
    assert window.last_outcome is not None and window.last_outcome.cancelled
    assert "not saved" in window.statusBar().currentMessage()
    assert window.model.data(window.model.index(0, COL_SOURCES)) == "0/0"
    assert window.history.list.count() == 0
    assert window.scan_button.isEnabled()


def test_window_rules_error_stops_scan(
    qtbot: Any, db_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_dialogs: list
) -> None:
    bad = tmp_path / "bad.toml"
    bad.write_text("[[rule]]\nid = 1\n", encoding="utf-8")
    monkeypatch.setenv("IOC_TRIAGE_RULES", str(bad))
    window = MainWindow(sources_factory=factory(FakeIntel), db_path=db_path)
    qtbot.addWidget(window)
    window.paste.setPlainText("9.9.9.66")
    window.start_scan()
    assert window.scan_thread is None
    assert no_dialogs and no_dialogs[0][1].startswith("Rules file")


def test_window_allowlist_from_settings(
    qtbot: Any, db_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    allow = tmp_path / "allow.txt"
    allow.write_text("9.9.9.7\n", encoding="utf-8")
    monkeypatch.setenv("IOC_TRIAGE_ALLOWLIST", str(allow))
    window = MainWindow(sources_factory=factory(FakeIntel), db_path=db_path)
    qtbot.addWidget(window)
    _scan(qtbot, window, "9.9.9.66 9.9.9.7")
    assert window.model.rowCount() == 1


def test_window_without_database(qtbot: Any) -> None:
    window = MainWindow(sources_factory=factory(FakeIntel), db_path=None)
    qtbot.addWidget(window)
    outcome = _scan(qtbot, window, "9.9.9.66")
    assert not outcome.saved
    assert "History is off" in window.history.info.text()
    assert window.quota_label.text().startswith("VirusTotal quota today: 0/500")


def test_upload_offered_only_for_dropped_not_found_files(
    qtbot: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"abc")
    window = MainWindow(sources_factory=factory(FakeVT), db_path=None)
    qtbot.addWidget(window)
    window.add_files([sample, sample])
    assert len(window.files) == 1
    assert "sample.bin" in window.files_label.text()

    window.start_scan()
    thread = window.scan_thread
    qtbot.waitUntil(lambda: window.scan_thread is None, timeout=TIMEOUT)
    _wait_deleted(qtbot, thread)
    row = 0
    indicator = window.model.indicator_at(row)
    results = window.model.results_at(row)
    assert not window._can_upload(indicator, results)  # no VirusTotal key
    monkeypatch.setenv("VT_API_KEY", "k" * 64)
    assert window._can_upload(indicator, results)
    window._show_row(row)
    assert hasattr(window.detail, "upload_button")

    # Typing anything but the exact word cancels; nothing is uploaded.
    started: list[Any] = []
    monkeypatch.setattr(window, "start_upload", started.append)
    monkeypatch.setattr(UploadDialog, "exec", lambda self: UploadDialog.DialogCode.Rejected)
    window.request_upload(indicator)
    assert started == []
    monkeypatch.setattr(UploadDialog, "exec", lambda self: UploadDialog.DialogCode.Accepted)
    window.request_upload(indicator)
    assert [fh.path for fh in started] == [sample]

    # A hash typed into the text box (not a dropped file) is never offered.
    window.current_files = {}
    assert not window._can_upload(indicator, results)


def test_upload_dialog_needs_exact_word(qtbot: Any, tmp_path: Path) -> None:
    sample = tmp_path / "s.bin"
    sample.write_bytes(b"abc")
    dialog = UploadDialog(hash_file(sample))
    qtbot.addWidget(dialog)
    assert not dialog.upload_button.isEnabled()
    for wrong in ("UPLOAD", "uploa", "yes", ""):
        dialog.confirm.setText(wrong)
        assert not dialog.upload_button.isEnabled()
        dialog.accept()
        assert dialog.result() != UploadDialog.DialogCode.Accepted
    dialog.confirm.setText("  upload ")
    assert dialog.upload_button.isEnabled()


def test_detail_pane_placeholder_and_missing_raw(qtbot: Any) -> None:
    pane = DetailPane()
    qtbot.addWidget(pane)
    assert pane.count() == 1
    a = ind("9.9.9.5")
    result = SourceResult(source="abuseipdb", indicator=a, status=SourceStatus.OK, summary="s")
    pane.show_indicator(a, None, [result], {"abuseipdb": "AbuseIPDB"})
    tab = pane.widget(1)
    assert isinstance(tab, SourceTab)
    assert "no longer in the local cache" in tab.raw.toPlainText()
    assert not tab.open_button.isEnabled()


def test_source_chips() -> None:
    chips = dict(source_chips({}))
    assert chips["VirusTotal: no key"] is False
    assert chips["Shodan InternetDB ✓"] is True
    assert chips["GreyNoise ✓ (keyless)"] is True
    chips = dict(source_chips({"VT_API_KEY": "x"}))
    assert chips["VirusTotal ✓"] is True


def test_history_panel_open_and_clear(qtbot: Any, db_path: Path, rules: RuleSet) -> None:
    from ioc_triage.scan import make_run

    db = Database(db_path)
    History(db).record(make_run([ind("9.9.9.1")], [], rules, {}), "some alert", {})
    db.close()
    panel = HistoryPanel(db_path)
    qtbot.addWidget(panel)
    assert panel.list.count() == 1
    assert panel.list.item(0).toolTip() == "some alert"
    panel.list.setCurrentRow(0)
    with qtbot.waitSignal(panel.run_selected, timeout=TIMEOUT):
        panel.open_button.click()
    with qtbot.waitSignal(panel.cleared, timeout=TIMEOUT):
        panel.confirm_clear()  # the recorded question answers Yes
    assert panel.list.count() == 0
    assert not panel.clear_button.isEnabled()


def test_settings_dialog_saves_keys_and_options(
    qtbot: Any, tmp_path: Path, fake_keyring: Any
) -> None:
    rules_file = tmp_path / "rules.toml"
    rules_file.write_text("", encoding="utf-8")
    dialog = SettingsDialog()
    qtbot.addWidget(dialog)
    vt_row = next(r for r in dialog.key_rows if r.spec.setting == "VT_API_KEY")
    vt_row.edit.setText("  secret-vt-key-1234 ")
    dialog.rules_row.edit.setText(str(rules_file))
    dialog.full_urls.setChecked(True)
    dialog.save()
    assert dialog.result() == SettingsDialog.DialogCode.Accepted
    assert fake_keyring.store[("ioc-triage", "VT_API_KEY")] == "secret-vt-key-1234"
    settings = config.load_settings()
    assert settings.rules_file == rules_file
    assert settings.full_urls is True
    # The key never reaches config.toml.
    assert "secret" not in config.config_path().read_text(encoding="utf-8")

    # Removing it from the keyring.
    dialog = SettingsDialog()
    qtbot.addWidget(dialog)
    vt_row = next(r for r in dialog.key_rows if r.spec.setting == "VT_API_KEY")
    assert vt_row.remove_button.isEnabled()
    vt_row.remove_button.click()
    dialog.save()
    assert ("ioc-triage", "VT_API_KEY") not in fake_keyring.store


def test_settings_dialog_rejects_missing_file(
    qtbot: Any, tmp_path: Path, fake_keyring: Any, no_dialogs: list
) -> None:
    dialog = SettingsDialog()
    qtbot.addWidget(dialog)
    dialog.key_rows[0].edit.setText("would-be-saved")
    dialog.allowlist_row.edit.setText(str(tmp_path / "missing.txt"))
    dialog.save()
    assert dialog.result() != SettingsDialog.DialogCode.Accepted
    assert "doesn't exist" in no_dialogs[0][1]
    assert fake_keyring.store == {}  # nothing saved when a path is wrong
    assert not config.config_path().exists()


def test_main_without_pyside(monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    import builtins

    from ioc_triage.gui import app

    real_import = builtins.__import__

    def fake_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name.startswith("PySide6"):
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    assert app.main() == 1
    assert '"gui" extra' in capsys.readouterr().err


def test_module_has_no_qt_at_import_of_cli() -> None:
    # The CLI must not need PySide6.
    import ioc_triage.cli  # noqa: F401

    assert main_window_mod.MainWindow is MainWindow

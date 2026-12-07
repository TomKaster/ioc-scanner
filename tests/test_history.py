"""Run history: migration 2, recording, listing, loading (raw responses back from the cache),
clearing, and the `ioc-scanner history` commands."""

from __future__ import annotations

import re
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ioc_scanner import storage
from ioc_scanner.cli import app
from ioc_scanner.engine.cache import Cache
from ioc_scanner.hashing import FileHashes
from ioc_scanner.history import History, HistoryError, preview
from ioc_scanner.models import (
    Coverage,
    Indicator,
    IndicatorType,
    Reason,
    ReasonSeverity,
    Run,
    Signal,
    SourceResult,
    SourceStatus,
    Verdict,
    VerdictLevel,
)
from ioc_scanner.scan import history_input
from ioc_scanner.sources.base import RawResponse
from ioc_scanner.storage import MIGRATIONS, Database

runner = CliRunner()
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def plain(text: str) -> str:
    return ANSI.sub("", text)


def ind(value: str, kind: IndicatorType = IndicatorType.IPV4) -> Indicator:
    return Indicator(type=kind, value=value, original=value)


def make_run(
    run_id: str = "r1",
    when: datetime | None = None,
    levels: tuple[VerdictLevel, ...] = (VerdictLevel.MALICIOUS, VerdictLevel.UNKNOWN),
) -> Run:
    indicators = [ind(f"198.51.100.{n}") for n in range(1, len(levels) + 1)]
    results = [
        SourceResult(
            source="internetdb",
            indicator=i,
            status=SourceStatus.OK,
            signals=[Signal(source="internetdb", name="port_count", value=2)],
            summary="2 open ports",
            raw={"ports": [80, 443]},
        )
        for i in indicators
    ]
    verdicts = [
        Verdict(
            indicator=i,
            level=lvl,
            reasons=(
                [
                    Reason(
                        rule_id="x",
                        text="bad",
                        source="internetdb",
                        severity=ReasonSeverity.MALICIOUS,
                    )
                ]
                if lvl == VerdictLevel.MALICIOUS
                else []
            ),
            coverage=Coverage(answered=1, applicable=1),
        )
        for i, lvl in zip(indicators, levels, strict=True)
    ]
    return Run(
        id=run_id,
        created_at=when or datetime(2026, 12, 5, 10, 0, tzinfo=UTC),
        indicators=indicators,
        results=results,
        verdicts=verdicts,
    )


@pytest.fixture
def db(tmp_path: Path):
    database = Database(tmp_path / "h.sqlite3")
    yield database
    database.close()


def test_migration_adds_history_tables(db: Database) -> None:
    assert db.schema_version == len(MIGRATIONS) == 2
    tables = {r["name"] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"runs", "run_items"} <= tables


def test_version_1_database_is_upgraded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "old.sqlite3"
    monkeypatch.setattr(storage, "MIGRATIONS", MIGRATIONS[:1])
    old = Database(path)
    old.execute("INSERT INTO quota (source, utc_day, used) VALUES ('virustotal', '2026-12-01', 7)")
    old.close()
    monkeypatch.setattr(storage, "MIGRATIONS", MIGRATIONS)
    new = Database(path)
    assert new.schema_version == 2
    assert new.execute("SELECT used FROM quota")[0]["used"] == 7  # old data kept
    History(new).record(make_run(), "text", {})
    new.close()


def test_record_and_list(db: Database) -> None:
    history = History(db)
    history.record(make_run("a", datetime(2026, 12, 5, tzinfo=UTC)), "first alert\nmore", {})
    history.record(
        make_run("b", datetime(2026, 12, 6, tzinfo=UTC), (VerdictLevel.SUSPICIOUS,)),
        "  \nsecond",
        {},
    )
    runs = history.list()
    assert [r.id for r in runs] == ["b", "a"]  # newest first
    assert runs[0].preview == "second"
    assert runs[0].indicator_count == 1
    assert runs[1].tally == {VerdictLevel.MALICIOUS: 1, VerdictLevel.UNKNOWN: 1}
    assert runs[1].tally_text() == "1 malicious, 1 unknown"
    assert history.count() == 2
    assert [r.id for r in history.list(limit=1)] == ["b"]


def test_record_stores_input_items_and_hash(db: Database) -> None:
    History(db).record(make_run(), "the alert text", {"internetdb": "Shodan InternetDB"})
    row = db.execute("SELECT * FROM runs")[0]
    assert row["input_text"] == "the alert text"
    assert len(row["input_sha256"]) == 64
    items = db.execute("SELECT * FROM run_items ORDER BY position")
    assert [(i["value"], i["verdict"]) for i in items] == [
        ("198.51.100.1", "malicious"),
        ("198.51.100.2", "unknown"),
    ]
    assert '"text": "bad"' in items[0]["reasons_json"]
    # The snapshot leaves the raw responses out.
    assert "443" not in row["summary_json"]


def test_load_round_trip_and_raw_from_cache(db: Database) -> None:
    run = make_run()
    History(db).record(run, "text", {"internetdb": "Shodan InternetDB"})
    stored = History(db).load("r1")
    assert stored is not None
    assert stored.input_text == "text"
    assert stored.names == {"internetdb": "Shodan InternetDB"}
    assert stored.run.verdicts == run.verdicts
    assert all(r.raw is None for r in stored.run.results)  # nothing cached

    now = datetime.now(UTC)
    cache = Cache(db, now=lambda: now)
    cache._put(
        "internetdb",
        IndicatorType.IPV4,
        "198.51.100.1",
        SourceStatus.OK,
        RawResponse(status_code=200, data={"ports": [22]}),
        timedelta(days=1),
    )
    stored = History(db).load("r1")
    assert stored is not None
    raws = {r.indicator.value: r.raw for r in stored.run.results}
    assert raws == {"198.51.100.1": {"ports": [22]}, "198.51.100.2": None}
    # Expired cache rows are not used.
    later = History(db).load("r1", now=now + timedelta(days=2))
    assert later is not None and all(r.raw is None for r in later.run.results)


def test_load_missing_and_damaged(db: Database) -> None:
    assert History(db).load("nope") is None
    History(db).record(make_run(), "t", {})
    db.execute("UPDATE runs SET summary_json = '{\"broken\": 1}'")
    with pytest.raises(HistoryError):
        History(db).load("r1")


def test_delete_one_and_clear_cascade(db: Database) -> None:
    history = History(db)
    history.record(make_run("a"), "a", {})
    history.record(make_run("b"), "b", {})
    assert history.delete("a") is True
    assert history.delete("a") is False
    assert history.count() == 1
    assert history.clear() == 1
    assert history.count() == 0
    assert db.execute("SELECT COUNT(*) AS n FROM run_items")[0]["n"] == 0


def test_clear_leaves_no_input_text_in_the_file(tmp_path: Path) -> None:
    path = tmp_path / "secret.sqlite3"
    marker = "CONFIDENTIAL-ALERT-TEXT-1234567890"
    database = Database(path)
    history = History(database)
    history.record(make_run(), marker * 20, {})
    history.clear()
    database.close()
    data = path.read_bytes()
    wal = path.with_name(path.name + "-wal")
    if wal.exists():
        data += wal.read_bytes()
    assert marker.encode() not in data


def test_cache_kept_when_history_cleared(db: Database) -> None:
    cache = Cache(db)
    cache._put(
        "internetdb", IndicatorType.IPV4, "1.2.3.4", SourceStatus.NOT_FOUND, None, timedelta(1)
    )
    History(db).record(make_run(), "t", {})
    History(db).clear()
    assert db.execute("SELECT COUNT(*) AS n FROM cache")[0]["n"] == 1


def test_preview() -> None:
    assert preview("\n\n  hello  \nworld") == "hello"
    assert preview("") == ""
    long = "x" * 200
    assert len(preview(long)) == 80 and preview(long).endswith("...")


def test_history_input_lists_files_not_contents(tmp_path: Path) -> None:
    fh = FileHashes(path=tmp_path / "a.exe", size=3, md5="m", sha1="s", sha256="f" * 64)
    assert history_input("text", []) == "text"
    assert history_input("", [fh]) == f"[file] a.exe sha256={'f' * 64}"
    assert history_input("text", [fh]) == f"text\n[file] a.exe sha256={'f' * 64}"


# --- CLI ---------------------------------------------------------------------------------

MD5 = "44d88612fea8a8f36de82e1278abb02f"


def _db() -> Database:
    return Database(storage.default_db_path())


def test_scan_records_history() -> None:
    # A hash only goes to keyed sources, so with no keys nothing touches the network.
    result = runner.invoke(app, ["scan", f"alert with {MD5}"])
    assert result.exit_code == 0, result.output
    database = _db()
    try:
        runs = History(database).list()
        assert len(runs) == 1
        assert runs[0].preview == f"alert with {MD5}"
        stored = History(database).load(runs[0].id)
        assert stored is not None
        assert stored.run.indicators[0].value == MD5
    finally:
        database.close()


def test_scan_with_hash_file_records_file_line(tmp_path: Path) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"abc")
    result = runner.invoke(app, ["scan", "--hash-file", str(sample)])
    assert result.exit_code == 0, result.output
    database = _db()
    try:
        text = database.execute("SELECT input_text FROM runs")[0]["input_text"]
    finally:
        database.close()
    assert text.startswith("[file] sample.bin sha256=ba7816bf")


def test_no_cache_scan_is_not_recorded() -> None:
    result = runner.invoke(app, ["scan", "--no-cache", MD5])
    assert result.exit_code == 0, result.output
    assert not storage.default_db_path().exists()


def test_scan_without_indicators_is_not_recorded() -> None:
    result = runner.invoke(app, ["scan", "nothing here"])
    assert result.exit_code == 0, result.output
    if storage.default_db_path().exists():
        database = _db()
        try:
            assert History(database).count() == 0
        finally:
            database.close()


def test_history_list_and_clear() -> None:
    result = runner.invoke(app, ["history", "list"])
    assert result.exit_code == 0
    assert "No saved scans" in result.output
    for _ in range(2):
        assert runner.invoke(app, ["scan", MD5]).exit_code == 0
    result = runner.invoke(app, ["history", "list", "-n", "1"])
    assert result.exit_code == 0, result.output
    out = plain(result.output)
    assert "1 of 2 saved scan(s)" in out
    assert "1 unknown" in out

    result = runner.invoke(app, ["history", "clear"], input="n\n")
    assert result.exit_code == 1
    assert "Nothing deleted" in result.output
    result = runner.invoke(app, ["history", "clear"], input="y\n")
    assert result.exit_code == 0, result.output
    assert "Deleted 2 saved scan(s)" in result.output
    result = runner.invoke(app, ["history", "clear", "--yes"])
    assert "No saved scans" in result.output


def test_history_clear_yes_skips_prompt() -> None:
    assert runner.invoke(app, ["scan", MD5]).exit_code == 0
    result = runner.invoke(app, ["history", "clear", "-y"])
    assert result.exit_code == 0
    assert "Deleted 1 saved scan(s)" in result.output


def test_history_rejects_newer_schema() -> None:
    path = storage.default_db_path()
    Database(path).close()
    conn = sqlite3.connect(path)
    conn.execute("UPDATE schema_version SET version = 99")
    conn.commit()
    conn.close()
    result = runner.invoke(app, ["history", "list"])
    assert result.exit_code == 2
    assert "schema version 99" in plain(result.output)

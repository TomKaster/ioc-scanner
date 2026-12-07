"""The one-time move of ioc-triage data to the new name."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from ioc_scanner import config, migrate, storage
from ioc_scanner.cli import app


@pytest.fixture
def legacy(hermetic_home: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An old ioc-triage folder (data and config together, as on Windows), and default
    (non-overridden) new locations inside the temp home."""
    old = hermetic_home / "legacy"
    old.mkdir()
    monkeypatch.setattr(migrate, "legacy_dirs", lambda: (old, old))
    monkeypatch.delenv(storage.DB_ENV_VAR)
    monkeypatch.delenv(config.CONFIG_ENV_VAR)
    new_dir = hermetic_home / "new"
    monkeypatch.setattr(storage, "default_db_path", lambda: new_dir / "ioc-scanner.sqlite3")
    monkeypatch.setattr(config, "config_path", lambda: new_dir / "config.toml")
    return old


def test_nothing_to_do_without_old_folders() -> None:
    report = migrate.migrate_legacy()
    assert report.summary() is None


def test_moves_database_config_and_keys(legacy: Path, fake_keyring: object) -> None:
    for suffix in ("", "-wal", "-shm"):
        (legacy / f"ioc-triage.sqlite3{suffix}").write_bytes(b"db" + suffix.encode())
    (legacy / "config.toml").write_text("full_urls = true\n", encoding="utf-8")
    store = fake_keyring.store  # type: ignore[attr-defined]
    store[("ioc-triage", "VT_API_KEY")] = "vt-old"
    store[("ioc-triage", "ABUSEIPDB_API_KEY")] = "aip-old"

    report = migrate.migrate_legacy()

    new_db = storage.default_db_path()
    assert new_db.read_bytes() == b"db"
    assert new_db.with_name(new_db.name + "-wal").read_bytes() == b"db-wal"
    assert config.config_path().read_text(encoding="utf-8") == "full_urls = true\n"
    assert store == {
        ("ioc-scanner", "VT_API_KEY"): "vt-old",
        ("ioc-scanner", "ABUSEIPDB_API_KEY"): "aip-old",
    }
    assert not legacy.exists()  # emptied, so removed
    assert report.moved == ["database", "settings", "2 API key(s)"]
    assert report.problems == []


def test_never_overwrites_and_leaves_a_note(legacy: Path, fake_keyring: object) -> None:
    (legacy / "ioc-triage.sqlite3").write_bytes(b"old")
    new_db = storage.default_db_path()
    new_db.parent.mkdir(parents=True)
    new_db.write_bytes(b"new")
    store = fake_keyring.store  # type: ignore[attr-defined]
    store[("ioc-triage", "VT_API_KEY")] = "vt-old"
    store[("ioc-scanner", "VT_API_KEY")] = "vt-new"

    report = migrate.migrate_legacy()

    assert new_db.read_bytes() == b"new"
    assert (legacy / "ioc-triage.sqlite3").read_bytes() == b"old"
    assert store[("ioc-scanner", "VT_API_KEY")] == "vt-new"
    assert store[("ioc-triage", "VT_API_KEY")] == "vt-old"  # differs, so kept
    assert (legacy / migrate.MARKER).exists()
    assert "kept the old database" in (report.summary() or "")
    # The note stops a second attempt.
    assert migrate.migrate_legacy().summary() is None


def test_an_override_defers_the_move(
    legacy: Path, hermetic_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (legacy / "ioc-triage.sqlite3").write_bytes(b"old")
    monkeypatch.setenv(storage.DB_ENV_VAR, str(hermetic_home / "elsewhere.sqlite3"))

    report = migrate.migrate_legacy()

    assert report.deferred
    assert (legacy / "ioc-triage.sqlite3").exists()
    assert not (legacy / migrate.MARKER).exists()  # tried again later

    monkeypatch.delenv(storage.DB_ENV_VAR)
    assert migrate.migrate_legacy().moved == ["database"]


def test_a_failure_is_reported_not_raised(legacy: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (legacy / "config.toml").write_text("x = 1\n", encoding="utf-8")

    def broken() -> Path:
        raise PermissionError("denied")

    monkeypatch.setattr(config, "config_path", broken)
    report = migrate.migrate_legacy()
    assert "couldn't move the old settings: denied" in (report.summary() or "")
    assert (legacy / "config.toml").exists()
    assert not (legacy / migrate.MARKER).exists()


def test_cli_reports_the_move(legacy: Path) -> None:
    (legacy / "config.toml").write_text("full_urls = true\n", encoding="utf-8")
    result = CliRunner().invoke(app, ["extract", "8.8.8[.]8"])
    assert result.exit_code == 0
    assert "moved from ioc-triage: settings" in result.stderr
    assert config.config_path().exists()

"""One-time move of data left by the tool's old name, ioc-triage.

The tool used to be called ioc-triage: its database, config.toml and keyring entries lived
under that name. On first start under the new name, :func:`migrate_legacy` moves them over:

* the database (with its -wal and -shm files), unless ``IOC_SCANNER_DB`` points elsewhere;
* config.toml, unless ``IOC_SCANNER_CONFIG`` points elsewhere;
* each API key in the keyring, from the service ``ioc-triage`` to ``ioc-scanner``.

While an override is set, that file waits for a start without one.

Nothing is overwritten: if the new location already has a file or key, the old one stays where it
is. Afterwards an old folder is removed when empty; otherwise a note is left in it, which also
stops the move from being tried again. The lookup cache isn't moved: it refills by itself.
A failure here never stops the tool; it is reported and the old data is left alone.
"""

from __future__ import annotations

import contextlib
import os
from dataclasses import dataclass, field
from pathlib import Path

import platformdirs

from ioc_scanner import config, storage

LEGACY_APP_NAME = "ioc-triage"
LEGACY_DB_FILENAME = "ioc-triage.sqlite3"
LEGACY_KEYRING_SERVICE = "ioc-triage"
MARKER = "MOVED-TO-ioc-scanner.txt"
DB_SUFFIXES = ("", "-wal", "-shm")


@dataclass
class MigrationReport:
    moved: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    deferred: bool = False  # something was left for later (an override path was set)

    def summary(self) -> str | None:
        """One line for the user, or None when nothing happened."""
        parts = []
        if self.moved:
            parts.append("moved from ioc-triage: " + ", ".join(self.moved))
        parts.extend(self.problems)
        return "; ".join(parts) or None


def legacy_dirs() -> tuple[Path, Path]:
    """The old data and config folders (the same folder on Windows and macOS)."""
    data = Path(platformdirs.user_data_dir(LEGACY_APP_NAME, appauthor=False))
    conf = Path(platformdirs.user_config_dir(LEGACY_APP_NAME, appauthor=False))
    return data, conf


def _move_db(old_dir: Path, report: MigrationReport) -> None:
    old = old_dir / LEGACY_DB_FILENAME
    if not old.exists():
        return
    if os.environ.get(storage.DB_ENV_VAR):
        report.deferred = True
        return
    new = storage.default_db_path()
    if new.exists():
        report.problems.append(f"kept the old database at {old} (a new one already exists)")
        return
    new.parent.mkdir(parents=True, exist_ok=True)
    for suffix in DB_SUFFIXES:
        src = old.with_name(old.name + suffix)
        if src.exists():
            os.replace(src, new.with_name(new.name + suffix))
    report.moved.append("database")


def _move_config(old_dir: Path, report: MigrationReport) -> None:
    old = old_dir / "config.toml"
    if not old.exists():
        return
    if os.environ.get(config.CONFIG_ENV_VAR):
        report.deferred = True
        return
    new = config.config_path()
    if new.exists():
        report.problems.append(f"kept the old settings at {old} (new settings already exist)")
        return
    new.parent.mkdir(parents=True, exist_ok=True)
    os.replace(old, new)
    report.moved.append("settings")


def _move_keys(report: MigrationReport) -> None:
    if not config.keyring_available():
        return
    kr = config._keyring()
    moved = 0
    for spec in config.KEYS:
        old = kr.get_password(LEGACY_KEYRING_SERVICE, spec.setting)
        if not old:
            continue
        current = config.keyring_get(spec.setting)
        if current is None:
            config.keyring_set(spec.setting, old)
            current = old
            moved += 1
        if current == old:  # the key is safe under the new name: drop the old copy
            with contextlib.suppress(kr.errors.PasswordDeleteError):
                kr.delete_password(LEGACY_KEYRING_SERVICE, spec.setting)
    if moved:
        report.moved.append(f"{moved} API key(s)")


def _finish(old_dir: Path) -> None:
    try:
        old_dir.rmdir()  # only succeeds when empty
    except OSError:
        (old_dir / MARKER).write_text(
            "ioc-triage is now called ioc-scanner. Its data was moved to the new folders;\n"
            "anything left here was kept because the new location already had its own copy.\n"
            "You can delete this folder once you no longer need it.\n",
            encoding="utf-8",
        )


def migrate_legacy() -> MigrationReport:
    """Move ioc-triage data to the new name, once. Safe to call on every start."""
    report = MigrationReport()
    pending = [d for d in dict.fromkeys(legacy_dirs()) if d.is_dir() and not (d / MARKER).exists()]
    if not pending:
        return report
    data_dir, config_dir = legacy_dirs()
    steps = (
        ("database", lambda: _move_db(data_dir, report)),
        ("settings", lambda: _move_config(config_dir, report)),
        ("API keys", lambda: _move_keys(report)),
    )
    failed = False
    for what, step in steps:
        try:
            step()
        except Exception as exc:  # never stop the tool over this
            failed = True
            report.problems.append(f"couldn't move the old {what}: {exc}")
    if not failed and not report.deferred:  # otherwise try again on a later start
        for old_dir in pending:
            try:
                _finish(old_dir)
            except OSError as exc:
                report.problems.append(f"couldn't tidy {old_dir}: {exc}")
    return report

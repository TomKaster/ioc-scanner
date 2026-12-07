"""The local SQLite database: location, connection setup and forward-only migrations.

The file lives in the platformdirs user data dir (``IOC_SCANNER_DB`` overrides the path). It runs
in WAL mode so the CLI and the GUI can use it at the same time. ``schema_version`` holds one row
with the number of migrations applied; each migration runs in its own transaction.
"""

from __future__ import annotations

import os
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import platformdirs

APP_NAME = "ioc-scanner"
DB_FILENAME = "ioc-scanner.sqlite3"
DB_ENV_VAR = "IOC_SCANNER_DB"

# Append only. Never edit a migration that has shipped: add a new one.
MIGRATIONS: tuple[str, ...] = (
    # 1: lookup cache and per-day quota counters
    """
    CREATE TABLE cache (
        source      TEXT NOT NULL,
        ioc_type    TEXT NOT NULL,
        value       TEXT NOT NULL,
        status      TEXT NOT NULL,
        raw_json    TEXT,
        fetched_at  TEXT NOT NULL,
        expires_at  TEXT NOT NULL,
        PRIMARY KEY (source, ioc_type, value)
    );
    CREATE INDEX cache_expires_at ON cache (expires_at);
    CREATE TABLE quota (
        source   TEXT NOT NULL,
        utc_day  TEXT NOT NULL,
        used     INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (source, utc_day)
    );
    """,
    # 2: run history (decision 7: the raw input text is always stored)
    """
    CREATE TABLE runs (
        id               TEXT PRIMARY KEY,
        created_at       TEXT NOT NULL,
        input_sha256     TEXT NOT NULL,
        input_text       TEXT NOT NULL,
        indicator_count  INTEGER NOT NULL,
        summary_json     TEXT NOT NULL
    );
    CREATE INDEX runs_created_at ON runs (created_at);
    CREATE TABLE run_items (
        run_id        TEXT NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
        position      INTEGER NOT NULL,
        ioc_type      TEXT NOT NULL,
        value         TEXT NOT NULL,
        verdict       TEXT NOT NULL,
        reasons_json  TEXT NOT NULL,
        PRIMARY KEY (run_id, position)
    );
    CREATE INDEX run_items_value ON run_items (ioc_type, value);
    """,
)


class SchemaTooNewError(RuntimeError):
    """The database was written by a newer ioc-scanner than this one."""


def default_db_path() -> Path:
    override = os.environ.get(DB_ENV_VAR)
    if override:
        return Path(override).expanduser()
    return Path(platformdirs.user_data_dir(APP_NAME, appauthor=False)) / DB_FILENAME


class Database:
    """One SQLite connection shared across threads behind a lock.

    The engine calls it through ``asyncio.to_thread``, so calls arrive from pool threads;
    ``check_same_thread=False`` plus the lock keeps that safe. Autocommit mode with explicit
    ``BEGIN`` statements, so transactions are exactly where ``transaction()`` puts them.
    """

    def __init__(self, path: Path | str | None = None) -> None:
        self.path = Path(path) if path is not None else default_db_path()
        if str(self.path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.path), isolation_level=None, check_same_thread=False, timeout=10
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=10000")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self.migrate()

    # --- connection use ---------------------------------------------------------------

    @contextmanager
    def transaction(self, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        """Run a block in one transaction. ``immediate`` takes the write lock up front, which
        read-modify-write blocks (the quota counter) need across processes."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
            try:
                yield self._conn
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            self._conn.execute("COMMIT")

    def execute(self, sql: str, params: tuple[object, ...] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # --- schema -----------------------------------------------------------------------

    @property
    def schema_version(self) -> int:
        rows = self.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='schema_version'"
        )
        if not rows:
            return 0
        row = self.execute("SELECT version FROM schema_version")
        return int(row[0]["version"]) if row else 0

    def migrate(self) -> None:
        with self.transaction(immediate=True) as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)")
            row = conn.execute("SELECT version FROM schema_version").fetchone()
            if row is None:
                conn.execute("INSERT INTO schema_version (version) VALUES (0)")
        current = self.schema_version
        if current > len(MIGRATIONS):
            raise SchemaTooNewError(
                f"{self.path} has schema version {current}, but this ioc-scanner only knows "
                f"{len(MIGRATIONS)}. Upgrade ioc-scanner or point {DB_ENV_VAR} at another file."
            )
        for number in range(current + 1, len(MIGRATIONS) + 1):
            with self.transaction(immediate=True) as conn:
                # Re-check inside the write lock: another process may have migrated meanwhile.
                (now,) = conn.execute("SELECT version FROM schema_version").fetchone()
                if now >= number:
                    continue
                for statement in _split_sql(MIGRATIONS[number - 1]):
                    conn.execute(statement)
                conn.execute("UPDATE schema_version SET version = ?", (number,))


def _split_sql(script: str) -> list[str]:
    """Split a migration into statements. Migrations hold only plain DDL, no triggers."""
    return [s.strip() for s in script.split(";") if s.strip()]

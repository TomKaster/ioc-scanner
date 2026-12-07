from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from ioc_scanner import storage
from ioc_scanner.engine.cache import Cache
from ioc_scanner.models import IndicatorType, SourceStatus
from ioc_scanner.sources.base import RawResponse
from ioc_scanner.storage import MIGRATIONS, Database, SchemaTooNewError, default_db_path


class FakeNow:
    def __init__(self) -> None:
        self.t = datetime(2026, 12, 4, 12, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.t

    def advance(self, **kw: float) -> None:
        self.t += timedelta(**kw)


@pytest.fixture
def db(tmp_path: Path) -> Database:
    d = Database(tmp_path / "t.sqlite3")
    yield d  # type: ignore[misc]
    d.close()


@pytest.fixture
def now() -> FakeNow:
    return FakeNow()


@pytest.fixture
def cache(db: Database, now: FakeNow) -> Cache:
    return Cache(db, now=now)


RAW = RawResponse(status_code=200, data={"ip": "8.8.8.8", "ports": [53]})
IP = IndicatorType.IPV4


# --- storage --------------------------------------------------------------------------------


def test_new_db_is_migrated_and_wal(db: Database) -> None:
    assert db.schema_version == len(MIGRATIONS)
    (mode,) = db.execute("PRAGMA journal_mode")[0]
    assert mode.lower() == "wal"
    tables = {r["name"] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"schema_version", "cache", "quota"} <= tables


def test_reopen_is_idempotent(tmp_path: Path) -> None:
    path = tmp_path / "t.sqlite3"
    Database(path).close()
    again = Database(path)
    assert again.schema_version == len(MIGRATIONS)
    assert len(again.execute("SELECT * FROM schema_version")) == 1
    again.close()


def test_migrations_apply_in_order(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "t.sqlite3"
    Database(path).close()
    extra = (*MIGRATIONS, "CREATE TABLE later (x INTEGER)")
    monkeypatch.setattr(storage, "MIGRATIONS", extra)
    db = Database(path)
    assert db.schema_version == len(extra)
    assert db.execute("SELECT name FROM sqlite_master WHERE name='later'")
    db.close()


def test_failed_migration_rolls_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "t.sqlite3"
    Database(path).close()
    monkeypatch.setattr(storage, "MIGRATIONS", (*MIGRATIONS, "CREATE TABLE ok (x); NOT SQL"))
    with pytest.raises(sqlite3.OperationalError):
        Database(path)
    monkeypatch.setattr(storage, "MIGRATIONS", MIGRATIONS)
    db = Database(path)
    assert db.schema_version == len(MIGRATIONS)
    assert not db.execute("SELECT name FROM sqlite_master WHERE name='ok'")
    db.close()


def test_newer_schema_refused(tmp_path: Path) -> None:
    path = tmp_path / "t.sqlite3"
    db = Database(path)
    db.execute("UPDATE schema_version SET version = 999")
    db.close()
    with pytest.raises(SchemaTooNewError):
        Database(path)


def test_default_path_env_override(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("IOC_SCANNER_DB", str(tmp_path / "x.db"))
    assert default_db_path() == tmp_path / "x.db"
    monkeypatch.delenv("IOC_SCANNER_DB")
    assert default_db_path().name == "ioc-scanner.sqlite3"
    assert "ioc-scanner" in str(default_db_path().parent)


# --- cache ------------------------------------------------------------------------------------


async def test_put_get_roundtrip(cache: Cache, now: FakeNow) -> None:
    assert await cache.get("internetdb", IP, "8.8.8.8") is None
    await cache.put("internetdb", IP, "8.8.8.8", SourceStatus.OK, RAW, timedelta(hours=1))
    entry = await cache.get("internetdb", IP, "8.8.8.8")
    assert entry is not None
    assert entry.status == SourceStatus.OK
    assert entry.raw == RAW
    assert entry.fetched_at == now.t
    assert entry.expires_at == now.t + timedelta(hours=1)


async def test_key_includes_source_and_type(cache: Cache) -> None:
    await cache.put("internetdb", IP, "8.8.8.8", SourceStatus.OK, RAW, timedelta(hours=1))
    assert await cache.get("other", IP, "8.8.8.8") is None
    assert await cache.get("internetdb", IndicatorType.DOMAIN, "8.8.8.8") is None


async def test_ttl_expiry(cache: Cache, now: FakeNow) -> None:
    await cache.put("s", IP, "1.1.1.1", SourceStatus.OK, RAW, timedelta(hours=1))
    now.advance(minutes=59)
    assert await cache.get("s", IP, "1.1.1.1") is not None
    now.advance(minutes=1)
    assert await cache.get("s", IP, "1.1.1.1") is None
    assert await cache.purge_expired() == 1


async def test_not_found_cached_without_raw(cache: Cache) -> None:
    await cache.put("s", IP, "1.1.1.1", SourceStatus.NOT_FOUND, None, timedelta(hours=1))
    entry = await cache.get("s", IP, "1.1.1.1")
    assert entry is not None and entry.status == SourceStatus.NOT_FOUND and entry.raw is None


@pytest.mark.parametrize("status", [SourceStatus.ERROR, SourceStatus.RATE_LIMITED])
async def test_errors_never_cached(cache: Cache, status: SourceStatus) -> None:
    with pytest.raises(ValueError):
        await cache.put("s", IP, "1.1.1.1", status, None, timedelta(hours=1))


async def test_put_replaces(cache: Cache) -> None:
    await cache.put("s", IP, "1.1.1.1", SourceStatus.NOT_FOUND, None, timedelta(hours=1))
    await cache.put("s", IP, "1.1.1.1", SourceStatus.OK, RAW, timedelta(hours=1))
    entry = await cache.get("s", IP, "1.1.1.1")
    assert entry is not None and entry.status == SourceStatus.OK


async def test_corrupt_row_is_a_miss(cache: Cache, db: Database) -> None:
    await cache.put("s", IP, "1.1.1.1", SourceStatus.OK, RAW, timedelta(hours=1))
    db.execute("UPDATE cache SET raw_json = 'not json'")
    assert await cache.get("s", IP, "1.1.1.1") is None


async def test_clear(cache: Cache) -> None:
    await cache.put("s", IP, "1.1.1.1", SourceStatus.OK, RAW, timedelta(hours=1))
    assert await cache.clear() == 1
    assert await cache.get("s", IP, "1.1.1.1") is None


async def test_shared_between_connections(tmp_path: Path, now: FakeNow) -> None:
    path = tmp_path / "t.sqlite3"
    a, b = Database(path), Database(path)
    await Cache(a, now=now).put("s", IP, "1.1.1.1", SourceStatus.OK, RAW, timedelta(hours=1))
    assert await Cache(b, now=now).get("s", IP, "1.1.1.1") is not None
    a.close()
    b.close()


# --- quota ------------------------------------------------------------------------------------


async def test_quota_counts_and_stops(cache: Cache) -> None:
    assert [await cache.try_consume_quota("vt", 3) for _ in range(4)] == [True, True, True, False]
    assert await cache.quota_used("vt") == 3
    assert await cache.quota_used("other") == 0


async def test_quota_resets_at_utc_midnight(cache: Cache, now: FakeNow) -> None:
    now.t = datetime(2026, 12, 4, 23, 59, tzinfo=UTC)
    assert await cache.try_consume_quota("vt", 1)
    assert not await cache.try_consume_quota("vt", 1)
    now.advance(minutes=1)
    assert await cache.try_consume_quota("vt", 1)


async def test_quota_shared_across_processes(tmp_path: Path, now: FakeNow) -> None:
    path = tmp_path / "t.sqlite3"
    a, b = Database(path), Database(path)
    ca, cb = Cache(a, now=now), Cache(b, now=now)
    assert await ca.try_consume_quota("vt", 2)
    assert await cb.try_consume_quota("vt", 2)
    assert not await ca.try_consume_quota("vt", 2)
    a.close()
    b.close()


async def test_mark_quota_exhausted(cache: Cache) -> None:
    await cache.mark_quota_exhausted("vt", 500)
    assert await cache.quota_used("vt") == 500
    assert not await cache.try_consume_quota("vt", 500)

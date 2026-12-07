"""Lookup cache and daily quota counters over ``storage.Database``.

Only ``ok`` and ``not_found`` answers are cached; errors never are. The raw response is stored,
not the parsed result, so a cache hit is parsed again and picks up parser fixes. All public
methods are async and run the SQLite work in a thread.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from ioc_scanner.models import IndicatorType, SourceStatus
from ioc_scanner.sources.base import RawResponse
from ioc_scanner.storage import Database

CACHEABLE = frozenset({SourceStatus.OK, SourceStatus.NOT_FOUND})


def utc_now() -> datetime:
    return datetime.now(UTC)


def _ts(when: datetime) -> str:
    # Fixed-width UTC ISO text, so string comparison in SQL is time comparison.
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse_ts(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)


@dataclass(frozen=True)
class CacheEntry:
    status: SourceStatus
    raw: RawResponse | None
    fetched_at: datetime
    expires_at: datetime


class Cache:
    def __init__(self, db: Database, now: Callable[[], datetime] = utc_now) -> None:
        self.db = db
        self._now = now

    # --- lookups ----------------------------------------------------------------------

    def _get(self, source: str, ioc_type: IndicatorType, value: str) -> CacheEntry | None:
        rows = self.db.execute(
            "SELECT status, raw_json, fetched_at, expires_at FROM cache "
            "WHERE source = ? AND ioc_type = ? AND value = ? AND expires_at > ?",
            (source, ioc_type.value, value, _ts(self._now())),
        )
        if not rows:
            return None
        row = rows[0]
        try:
            status = SourceStatus(row["status"])
            raw = (
                RawResponse.model_validate_json(row["raw_json"])
                if row["raw_json"] is not None
                else None
            )
        except ValueError:
            return None  # unreadable row: treat as a miss, the next put replaces it
        return CacheEntry(status, raw, _parse_ts(row["fetched_at"]), _parse_ts(row["expires_at"]))

    def _put(
        self,
        source: str,
        ioc_type: IndicatorType,
        value: str,
        status: SourceStatus,
        raw: RawResponse | None,
        ttl: timedelta,
    ) -> None:
        if status not in CACHEABLE:
            raise ValueError(f"status {status} is never cached")
        now = self._now()
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO cache "
                "(source, ioc_type, value, status, raw_json, fetched_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    source,
                    ioc_type.value,
                    value,
                    status.value,
                    raw.model_dump_json() if raw is not None else None,
                    _ts(now),
                    _ts(now + ttl),
                ),
            )

    def _forget(self, source: str, ioc_type: IndicatorType, value: str) -> int:
        with self.db.transaction() as conn:
            cur = conn.execute(
                "DELETE FROM cache WHERE source = ? AND ioc_type = ? AND value = ?",
                (source, ioc_type.value, value),
            )
            return cur.rowcount

    def _purge_expired(self) -> int:
        with self.db.transaction() as conn:
            cur = conn.execute("DELETE FROM cache WHERE expires_at <= ?", (_ts(self._now()),))
            return cur.rowcount

    def _clear(self) -> int:
        with self.db.transaction() as conn:
            return conn.execute("DELETE FROM cache").rowcount

    async def get(self, source: str, ioc_type: IndicatorType, value: str) -> CacheEntry | None:
        return await asyncio.to_thread(self._get, source, ioc_type, value)

    async def put(
        self,
        source: str,
        ioc_type: IndicatorType,
        value: str,
        status: SourceStatus,
        raw: RawResponse | None,
        ttl: timedelta,
    ) -> None:
        await asyncio.to_thread(self._put, source, ioc_type, value, status, raw, ttl)

    async def forget(self, source: str, ioc_type: IndicatorType, value: str) -> int:
        """Drop one cached answer (after an upload, so the next scan asks again)."""
        return await asyncio.to_thread(self._forget, source, ioc_type, value)

    async def purge_expired(self) -> int:
        return await asyncio.to_thread(self._purge_expired)

    async def clear(self) -> int:
        return await asyncio.to_thread(self._clear)

    # --- daily quota --------------------------------------------------------------------

    def _utc_day(self) -> str:
        return self._now().astimezone(UTC).strftime("%Y-%m-%d")

    def _try_consume(self, source: str, limit: int) -> bool:
        day = self._utc_day()
        with self.db.transaction(immediate=True) as conn:
            row = conn.execute(
                "SELECT used FROM quota WHERE source = ? AND utc_day = ?", (source, day)
            ).fetchone()
            used = int(row["used"]) if row else 0
            if used >= limit:
                return False
            conn.execute(
                "INSERT INTO quota (source, utc_day, used) VALUES (?, ?, 1) "
                "ON CONFLICT (source, utc_day) DO UPDATE SET used = used + 1",
                (source, day),
            )
            return True

    def _quota_used(self, source: str) -> int:
        rows = self.db.execute(
            "SELECT used FROM quota WHERE source = ? AND utc_day = ?", (source, self._utc_day())
        )
        return int(rows[0]["used"]) if rows else 0

    def _exhaust(self, source: str, limit: int) -> None:
        with self.db.transaction(immediate=True) as conn:
            conn.execute(
                "INSERT INTO quota (source, utc_day, used) VALUES (?, ?, ?) "
                "ON CONFLICT (source, utc_day) DO UPDATE SET used = MAX(used, excluded.used)",
                (source, self._utc_day(), limit),
            )

    async def try_consume_quota(self, source: str, limit: int) -> bool:
        """Count one request against today's (UTC) quota. False if it is already used up."""
        return await asyncio.to_thread(self._try_consume, source, limit)

    async def quota_used(self, source: str) -> int:
        return await asyncio.to_thread(self._quota_used, source)

    def quota_used_now(self, source: str) -> int:
        """Synchronous ``quota_used`` for callers with no event loop (the GUI status bar)."""
        return self._quota_used(source)

    async def mark_quota_exhausted(self, source: str, limit: int) -> None:
        """The source said the daily quota is gone: record that for other processes too."""
        await asyncio.to_thread(self._exhaust, source, limit)

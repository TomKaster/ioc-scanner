"""Run history in the local SQLite database (decision 7).

Every scan that uses the database is saved: the raw input text (always, as decision 7 says),
one ``run_items`` row per indicator with its verdict and reasons, and a snapshot of the run in
``summary_json``. The snapshot leaves out each source's raw response to keep the file small;
``load`` puts it back from the lookup cache while the cache still holds it.

``clear`` deletes every run with SQLite's ``secure_delete`` on and truncates the WAL, so the
alert text doesn't linger in free pages of the file.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime

from pydantic import BaseModel, ValidationError

from ioc_scanner.models import Run, SourceResult, SourceStatus, VerdictLevel
from ioc_scanner.sources.base import RawResponse
from ioc_scanner.storage import Database

SNAPSHOT_VERSION = 1
# Plain strings: `"x" in VerdictLevel` raises TypeError on Python 3.11.
_LEVELS = frozenset(level.value for level in VerdictLevel)


def _ts(when: datetime) -> str:
    # Same fixed-width UTC text as the cache, so ORDER BY created_at is time order.
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse_ts(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)


class _Snapshot(BaseModel):
    version: int = SNAPSHOT_VERSION
    names: dict[str, str]
    tally: dict[str, int]
    run: Run


@dataclass(frozen=True)
class RunSummary:
    """One line of the history list."""

    id: str
    created_at: datetime
    indicator_count: int
    tally: dict[VerdictLevel, int]
    preview: str  # the first line of the input text, shortened

    def tally_text(self) -> str:
        parts = [f"{self.tally[lvl]} {lvl.label}" for lvl in VerdictLevel if self.tally.get(lvl)]
        return ", ".join(parts) or "no indicators"


@dataclass(frozen=True)
class StoredRun:
    run: Run
    names: dict[str, str]
    input_text: str


PREVIEW_CHARS = 80


def preview(text: str) -> str:
    line = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
    return line if len(line) <= PREVIEW_CHARS else line[: PREVIEW_CHARS - 3] + "..."


class HistoryError(RuntimeError):
    """A stored run can't be read back (unknown snapshot version or damaged row)."""


class History:
    """Synchronous access to the ``runs``/``run_items`` tables. The GUI calls it from worker
    threads or between scans; ``Database`` serializes access."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def record(self, run: Run, input_text: str, names: Mapping[str, str]) -> None:
        tally = Counter(v.level.value for v in run.verdicts)
        snapshot = _Snapshot(
            names=dict(names),
            tally=dict(tally),
            run=run.model_copy(
                update={"results": [r.model_copy(update={"raw": None}) for r in run.results]}
            ),
        )
        digest = hashlib.sha256(input_text.encode("utf-8", errors="surrogatepass")).hexdigest()
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO runs "
                "(id, created_at, input_sha256, input_text, indicator_count, summary_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    run.id,
                    _ts(run.created_at),
                    digest,
                    input_text,
                    len(run.indicators),
                    snapshot.model_dump_json(),
                ),
            )
            conn.executemany(
                "INSERT INTO run_items (run_id, position, ioc_type, value, verdict, reasons_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (
                        run.id,
                        pos,
                        v.indicator.type.value,
                        v.indicator.value,
                        v.level.value,
                        json.dumps([r.model_dump(mode="json") for r in v.reasons]),
                    )
                    for pos, v in enumerate(run.verdicts)
                ],
            )

    def list(self, limit: int | None = None) -> list[RunSummary]:
        sql = (
            "SELECT id, created_at, indicator_count, input_text, "
            "(SELECT json_group_object(verdict, n) FROM "
            " (SELECT verdict, COUNT(*) AS n FROM run_items WHERE run_id = runs.id "
            "  GROUP BY verdict)) AS tally "
            "FROM runs ORDER BY created_at DESC, rowid DESC"
        )
        params: tuple[object, ...] = ()
        if limit is not None:
            sql += " LIMIT ?"
            params = (limit,)
        out: list[RunSummary] = []
        for row in self.db.execute(sql, params):
            raw_tally = json.loads(row["tally"] or "{}")
            tally = {VerdictLevel(k): int(n) for k, n in raw_tally.items() if k in _LEVELS}
            out.append(
                RunSummary(
                    id=row["id"],
                    created_at=_parse_ts(row["created_at"]),
                    indicator_count=int(row["indicator_count"]),
                    tally=tally,
                    preview=preview(row["input_text"]),
                )
            )
        return out

    def count(self) -> int:
        return int(self.db.execute("SELECT COUNT(*) AS n FROM runs")[0]["n"])

    def load(self, run_id: str, *, now: datetime | None = None) -> StoredRun | None:
        rows = self.db.execute("SELECT input_text, summary_json FROM runs WHERE id = ?", (run_id,))
        if not rows:
            return None
        try:
            snapshot = _Snapshot.model_validate_json(rows[0]["summary_json"])
        except ValidationError as exc:
            raise HistoryError(f"run {run_id} can't be read: {exc.error_count()} error(s)") from exc
        if snapshot.version != SNAPSHOT_VERSION:
            raise HistoryError(f"run {run_id} has snapshot version {snapshot.version}")
        run = snapshot.run.model_copy(
            update={"results": [self._with_raw(r, now) for r in snapshot.run.results]}
        )
        return StoredRun(run=run, names=snapshot.names, input_text=rows[0]["input_text"])

    def _with_raw(self, result: SourceResult, now: datetime | None) -> SourceResult:
        """Put the raw response back from the cache, if the cache still has this answer."""
        if result.status not in (SourceStatus.OK, SourceStatus.NOT_FOUND):
            return result
        key = result.queried_as or result.indicator.value
        rows = self.db.execute(
            "SELECT raw_json FROM cache WHERE source = ? AND ioc_type = ? AND value = ? "
            "AND expires_at > ?",
            (result.source, result.indicator.type.value, key, _ts(now or datetime.now(UTC))),
        )
        if not rows or rows[0]["raw_json"] is None:
            return result
        try:
            raw = RawResponse.model_validate_json(rows[0]["raw_json"])
        except ValidationError:
            return result
        return result.model_copy(update={"raw": raw.data})

    def delete(self, run_id: str) -> bool:
        with self.db.transaction() as conn:
            return conn.execute("DELETE FROM runs WHERE id = ?", (run_id,)).rowcount > 0

    def clear(self) -> int:
        """Delete every run. Returns how many were deleted."""
        with self.db.transaction() as conn:
            conn.execute("PRAGMA secure_delete = ON")
            try:
                n = conn.execute("DELETE FROM runs").rowcount
            finally:
                conn.execute("PRAGMA secure_delete = OFF")
        # Old pages may still sit in the WAL file: copy back and truncate it.
        self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return n

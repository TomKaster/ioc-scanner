"""Background threads for the GUI: the scan (asyncio engine on its own event loop inside a
``QThread``, results sent to the window through Qt signals) and the VirusTotal upload.

Signals emitted from ``run()`` cross to the GUI thread as queued connections, so slots always
run on the GUI thread.
"""

from __future__ import annotations

import asyncio
import contextlib
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import httpx
from PySide6.QtCore import QThread, Signal

from ioc_scanner.engine.cache import Cache
from ioc_scanner.engine.runner import Runner
from ioc_scanner.extract import Allowlist, extract
from ioc_scanner.hashing import FileHashes, hash_file
from ioc_scanner.history import History
from ioc_scanner.models import Indicator, IndicatorType, Run, SourceResult
from ioc_scanner.scan import (
    history_input,
    http_client,
    make_run,
    merge_file_indicators,
    upload_file,
)
from ioc_scanner.sources.base import Source, SourceError
from ioc_scanner.storage import Database
from ioc_scanner.verdict import RuleSet

SourcesFactory = Callable[[httpx.AsyncClient], list[Source]]


@dataclass
class ScanJob:
    text: str
    rules: RuleSet
    sources_factory: SourcesFactory
    files: list[Path] = field(default_factory=list)
    allowlist: list[str] = field(default_factory=list)
    derived: bool = True
    db_path: Path | None = None  # None: no cache and no history
    read_cache: bool = True


@dataclass
class ScanPlan:
    """Sent once the indicators are known, before any lookup."""

    indicators: list[Indicator]
    names: dict[str, str]
    # Lookups each indicator will get (indicator key -> count); 0 means no source covers it.
    expected: dict[tuple[IndicatorType, str], int]
    files: list[FileHashes]

    @property
    def total(self) -> int:
        return sum(self.expected.values())


@dataclass
class ScanOutcome:
    run: Run | None = None
    names: dict[str, str] = field(default_factory=dict)
    files: list[FileHashes] = field(default_factory=list)
    cancelled: bool = False
    saved: bool = False  # recorded in history
    error: str | None = None


class ScanThread(QThread):
    planned = Signal(object)  # ScanPlan
    result = Signal(object)  # SourceResult
    done = Signal(object)  # ScanOutcome

    def __init__(self, job: ScanJob, parent: object = None) -> None:
        super().__init__(parent)  # type: ignore[arg-type]
        self.job = job
        self._lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._consumer: asyncio.Task[None] | None = None
        self._cancel_requested = False

    # Called from the GUI thread.
    def cancel(self) -> None:
        with self._lock:
            self._cancel_requested = True
            if self._loop is not None and self._consumer is not None:
                self._loop.call_soon_threadsafe(self._consumer.cancel)

    @property
    def cancel_requested(self) -> bool:
        with self._lock:
            return self._cancel_requested

    def run(self) -> None:
        try:
            outcome = asyncio.run(self._scan())
        except Exception as exc:  # anything unexpected must still end the scan in the window
            outcome = ScanOutcome(error=f"{type(exc).__name__}: {exc}")
        self.done.emit(outcome)

    async def _scan(self) -> ScanOutcome:
        job = self.job
        files: list[FileHashes] = []
        for path in job.files:
            try:
                files.append(await asyncio.to_thread(hash_file, path))
            except OSError as exc:
                return ScanOutcome(error=f"Cannot read {path}: {exc.strerror}")
            if self.cancel_requested:
                return ScanOutcome(cancelled=True, files=files)
        indicators: list[Indicator] = []
        if job.text.strip():
            indicators = await asyncio.to_thread(
                extract, job.text, allowlist=Allowlist(job.allowlist), derived=job.derived
            )
        indicators = merge_file_indicators(indicators, files)

        db = Database(job.db_path) if job.db_path is not None else None
        try:
            cache = Cache(db) if db is not None else None
            async with http_client() as client:
                sources = job.sources_factory(client)
                names = {s.name: s.display_name for s in sources}
                active = [s for s in sources if s.enabled()]
                expected = {
                    i.key: sum(1 for s in active if s.supports_indicator(i)) for i in indicators
                }
                self.planned.emit(ScanPlan(indicators, names, expected, files))
                runner = Runner(sources, cache, read_cache=job.read_cache)
                results: list[SourceResult] = []
                cancelled = await self._consume(runner, indicators, results)
            run = make_run(indicators, results, job.rules, names)
            saved = False
            # A cancelled scan stays in the window but isn't saved: it would look complete later.
            if db is not None and indicators and not cancelled:
                await asyncio.to_thread(
                    History(db).record, run, history_input(job.text, files), names
                )
                saved = True
            return ScanOutcome(run, names, files, cancelled=cancelled, saved=saved)
        finally:
            if db is not None:
                db.close()

    async def _consume(
        self, runner: Runner, indicators: list[Indicator], results: list[SourceResult]
    ) -> bool:
        """Stream results into ``results``; True if the user cancelled."""

        async def consume() -> None:
            async with contextlib.aclosing(runner.run(indicators)) as stream:
                async for item in stream:
                    results.append(item)
                    self.result.emit(item)

        with self._lock:
            if self._cancel_requested:
                return True
            self._loop = asyncio.get_running_loop()
            self._consumer = asyncio.create_task(consume())
        try:
            await self._consumer
        except asyncio.CancelledError:
            return True
        finally:
            with self._lock:
                self._consumer = None
                self._loop = None
        return False


class UploadThread(QThread):
    """Uploads one file. Only started after the user typed the confirmation word."""

    waiting = Signal(float)  # rate limited: seconds before the retry
    succeeded = Signal(str)  # analysis id
    failed = Signal(str)

    def __init__(
        self, fh: FileHashes, api_key: str, db_path: Path | None, parent: object = None
    ) -> None:
        super().__init__(parent)  # type: ignore[arg-type]
        self.fh = fh
        self.api_key = api_key
        self.db_path = db_path

    def run(self) -> None:
        try:
            analysis = asyncio.run(self._upload())
        except SourceError as exc:
            self.failed.emit(str(exc))
        except OSError as exc:
            self.failed.emit(f"Cannot read {self.fh.path}: {exc.strerror}")
        except Exception as exc:
            self.failed.emit(f"{type(exc).__name__}: {exc}")
        else:
            self.succeeded.emit(analysis)

    async def _upload(self) -> str:
        db = Database(self.db_path) if self.db_path is not None else None
        try:
            cache = Cache(db) if db is not None else None
            return await upload_file(self.fh, self.api_key, cache, on_wait=self.waiting.emit)
        finally:
            if db is not None:
                db.close()

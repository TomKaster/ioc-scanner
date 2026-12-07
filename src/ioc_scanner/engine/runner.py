"""The runner: fan indicators out to sources and stream results back as they arrive.

Per source there is one ordered queue served by ``Source.concurrency`` workers, so direct
indicators reach a source (and its quota) before derived ones (decision 6). For each
(indicator, source) pair a worker checks the cache, waits on the source's token bucket, counts
the daily quota, fetches, parses and stores. The runner owns retries and backoff; sources never
sleep.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, Callable, Iterable
from dataclasses import dataclass, field

from ioc_scanner.engine.cache import Cache, utc_now
from ioc_scanner.engine.ratelimit import Sleep, TokenBucket, UnlimitedBucket, backoff_delay
from ioc_scanner.models import Indicator, SourceResult, SourceStatus
from ioc_scanner.sources.base import (
    AuthError,
    BadInput,
    NotFound,
    QuotaExhausted,
    RateLimited,
    RawResponse,
    Source,
    SourceError,
    Transient,
    Unsupported,
)

Bucket = TokenBucket | UnlimitedBucket

# Cap on how long one Retry-After may stall a source before the lookup is given up.
MAX_RETRY_AFTER = 120.0


def order_indicators(indicators: Iterable[Indicator]) -> list[Indicator]:
    """Direct indicators first, then derived, each group in input order."""
    items = list(indicators)
    return [i for i in items if i.derived_from is None] + [
        i for i in items if i.derived_from is not None
    ]


@dataclass
class _SourceState:
    source: Source
    bucket: Bucket
    queue: asyncio.Queue[Indicator] = field(default_factory=asyncio.Queue)
    # Once set, every remaining lookup for the source gets this status without a request.
    stop_status: SourceStatus | None = None
    stop_message: str | None = None


class Runner:
    def __init__(
        self,
        sources: Iterable[Source],
        cache: Cache | None = None,
        *,
        read_cache: bool = True,
        max_retries: int = 3,
        sleep: Sleep = asyncio.sleep,
        buckets: dict[str, Bucket] | None = None,
        backoff: Callable[[int], float] = backoff_delay,
    ) -> None:
        self.sources = list(sources)
        self.cache = cache
        self.read_cache = read_cache
        self.max_retries = max_retries
        self._sleep = sleep
        self._backoff = backoff
        self._buckets = buckets or {}

    def _bucket_for(self, source: Source) -> Bucket:
        if source.name in self._buckets:
            return self._buckets[source.name]
        if source.rate.per_minute is None:
            return UnlimitedBucket()
        return TokenBucket.per_minute(source.rate.per_minute, source.rate.burst)

    @staticmethod
    def plan(sources: Iterable[Source], indicators: Iterable[Indicator]) -> int:
        """How many results ``run`` will yield for these inputs."""
        srcs = list(sources)
        return sum(1 for ind in indicators for s in srcs if s.supports_indicator(ind))

    async def run(self, indicators: Iterable[Indicator]) -> AsyncGenerator[SourceResult, None]:
        """Yield one ``SourceResult`` per (indicator, supporting source) pair, in completion
        order. Pairs a source doesn't support yield nothing. A source without its key yields
        ``skipped_no_key`` at once. Errors become results; the iterator itself doesn't raise.
        """
        ordered = order_indicators(indicators)
        out: asyncio.Queue[SourceResult] = asyncio.Queue()
        workers: list[asyncio.Task[None]] = []

        for source in self.sources:
            wanted = [i for i in ordered if source.supports_indicator(i)]
            if not wanted:
                continue
            if not source.enabled():
                for ind in wanted:
                    out.put_nowait(
                        SourceResult(
                            source=source.name,
                            indicator=ind,
                            status=SourceStatus.SKIPPED_NO_KEY,
                            summary=f"{source.display_name}: no API key configured",
                        )
                    )
                continue
            state = _SourceState(source, self._bucket_for(source))
            for ind in wanted:
                state.queue.put_nowait(ind)
            for _ in range(max(1, min(source.concurrency, len(wanted)))):
                workers.append(asyncio.create_task(self._worker(state, out)))

        done = asyncio.gather(*workers)
        try:
            while True:
                if not out.empty():
                    yield out.get_nowait()
                    continue
                if done.done():
                    break
                getter: asyncio.Future[SourceResult] = asyncio.ensure_future(out.get())
                waiting: set[asyncio.Future[object]] = {getter, done}  # type: ignore[arg-type]
                await asyncio.wait(waiting, return_when=asyncio.FIRST_COMPLETED)
                if getter.done():
                    yield getter.result()
                else:
                    getter.cancel()
            await done  # surfaces a bug in a worker instead of hiding it
        finally:
            for task in workers:
                task.cancel()
            await asyncio.gather(*workers, return_exceptions=True)
            if done.done() and not done.cancelled():
                done.exception()  # mark retrieved; it was raised above if it mattered

    async def collect(self, indicators: Iterable[Indicator]) -> list[SourceResult]:
        return [r async for r in self.run(indicators)]

    # --- per lookup -----------------------------------------------------------------------

    async def _worker(self, state: _SourceState, out: asyncio.Queue[SourceResult]) -> None:
        while True:
            try:
                ind = state.queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            try:
                result = await self._lookup(state, ind)
            except Exception as exc:  # a buggy parser must not take the run down
                result = self._error(state.source, ind, f"internal error: {exc!r}")
            out.put_nowait(state.source.finish(ind, result))

    async def _lookup(self, state: _SourceState, ind: Indicator) -> SourceResult:
        source = state.source
        if state.stop_status is not None:
            return self._stopped(state, ind)

        if self.cache is not None and self.read_cache:
            cached = await self._from_cache(source, ind)
            if cached is not None:
                return cached

        attempt = 0
        while True:
            if state.stop_status is not None:
                return self._stopped(state, ind)
            await state.bucket.acquire()
            if state.stop_status is not None:
                return self._stopped(state, ind)
            if not await self._consume_quota(state):
                return self._stopped(state, ind)
            try:
                raw = await source.fetch(ind)
            except NotFound:
                await self._store(source, ind, SourceStatus.NOT_FOUND, None)
                result = source.not_found_result(ind)
                return result.model_copy(update={"fetched_at": utc_now()})
            except Unsupported as exc:
                return self._result(
                    source, ind, SourceStatus.UNSUPPORTED, summary=str(exc) or "unsupported"
                )
            except QuotaExhausted as exc:
                await self._exhaust_quota(state, str(exc))
                return self._stopped(state, ind)
            except AuthError as exc:
                state.stop_status = SourceStatus.ERROR
                state.stop_message = f"authentication failed ({exc}); check the API key"
                return self._stopped(state, ind)
            except RateLimited as exc:
                if attempt >= self.max_retries:
                    return self._result(source, ind, SourceStatus.RATE_LIMITED, error=str(exc))
                wait = exc.retry_after if exc.retry_after is not None else self._backoff(attempt)
                if wait > MAX_RETRY_AFTER:
                    return self._result(
                        source,
                        ind,
                        SourceStatus.RATE_LIMITED,
                        error=f"{exc}; retry after {wait:.0f}s",
                    )
                # Pausing the bucket holds back every worker of this source, not just this one.
                state.bucket.block_for(wait)
                if isinstance(state.bucket, UnlimitedBucket):
                    await self._sleep(wait)
                attempt += 1
                continue
            except Transient as exc:
                if attempt >= self.max_retries:
                    return self._error(source, ind, f"{exc} (gave up after {attempt + 1} tries)")
                await self._sleep(self._backoff(attempt))
                attempt += 1
                continue
            except (BadInput, SourceError) as exc:
                return self._error(source, ind, str(exc) or exc.__class__.__name__)

            result = source.parse(ind, raw)
            if result.status in (SourceStatus.OK, SourceStatus.NOT_FOUND):
                await self._store(
                    source, ind, result.status, raw if result.status == SourceStatus.OK else None
                )
            return result.model_copy(update={"fetched_at": utc_now()})

    async def _from_cache(self, source: Source, ind: Indicator) -> SourceResult | None:
        assert self.cache is not None
        entry = await self.cache.get(source.name, ind.type, source.query_value(ind))
        if entry is None:
            return None
        if entry.status == SourceStatus.NOT_FOUND:
            result = source.not_found_result(ind)
        elif entry.raw is not None:
            try:
                result = source.parse(ind, entry.raw)
            except Exception:
                return None  # the parser can't read the old answer: fetch a fresh one
        else:
            return None
        return result.model_copy(update={"from_cache": True, "fetched_at": entry.fetched_at})

    async def _store(
        self, source: Source, ind: Indicator, status: SourceStatus, raw: RawResponse | None
    ) -> None:
        if self.cache is None:
            return
        ttl = source.ttl.hit if status == SourceStatus.OK else source.ttl.not_found
        await self.cache.put(source.name, ind.type, source.query_value(ind), status, raw, ttl)

    async def _consume_quota(self, state: _SourceState) -> bool:
        limit = state.source.rate.per_day
        if limit is None or self.cache is None:
            return True
        if await self.cache.try_consume_quota(state.source.name, limit):
            return True
        state.stop_status = SourceStatus.QUOTA_EXHAUSTED
        state.stop_message = f"daily quota of {limit} used up (resets 00:00 UTC)"
        return False

    async def _exhaust_quota(self, state: _SourceState, message: str) -> None:
        state.stop_status = SourceStatus.QUOTA_EXHAUSTED
        state.stop_message = message or "quota used up"
        limit = state.source.rate.per_day
        if limit is not None and self.cache is not None:
            await self.cache.mark_quota_exhausted(state.source.name, limit)

    # --- result builders ------------------------------------------------------------------

    def _stopped(self, state: _SourceState, ind: Indicator) -> SourceResult:
        assert state.stop_status is not None
        return self._result(
            state.source, ind, state.stop_status, error=state.stop_message, summary=None
        )

    @staticmethod
    def _result(
        source: Source,
        ind: Indicator,
        status: SourceStatus,
        *,
        error: str | None = None,
        summary: str | None = None,
    ) -> SourceResult:
        return SourceResult(
            source=source.name,
            indicator=ind,
            status=status,
            summary=summary or (f"{source.display_name}: {error}" if error else ""),
            link=source.link(ind),
            error=error,
        )

    def _error(self, source: Source, ind: Indicator, message: str) -> SourceResult:
        return self._result(source, ind, SourceStatus.ERROR, error=message)

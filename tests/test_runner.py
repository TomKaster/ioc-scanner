"""Runner tests with scripted fake sources (no HTTP) plus one end-to-end run through InternetDB
with respx."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any, ClassVar

import httpx
import pytest
import respx

from ioc_scanner.engine.cache import Cache
from ioc_scanner.engine.ratelimit import UnlimitedBucket
from ioc_scanner.engine.runner import Runner, order_indicators
from ioc_scanner.models import Indicator, IndicatorType, Signal, SourceResult, SourceStatus
from ioc_scanner.sources.base import (
    AuthError,
    BadInput,
    NotFound,
    QuotaExhausted,
    RateLimit,
    RateLimited,
    RawResponse,
    Source,
    Transient,
)
from ioc_scanner.sources.internetdb import InternetDB
from ioc_scanner.storage import Database

FIXTURES = Path(__file__).parent / "fixtures" / "internetdb"


def ind(value: str, kind: IndicatorType = IndicatorType.IPV4, derived: str | None = None):
    return Indicator(type=kind, value=value, original=value, derived_from=derived)


Script = Callable[[Indicator, int], RawResponse]


class FakeSource(Source):
    """Answers from ``script(indicator, call_number)``, which may raise ``SourceError``s."""

    name: ClassVar[str] = "fake"
    display_name: ClassVar[str] = "Fake"
    supports: ClassVar[frozenset[IndicatorType]] = frozenset({IndicatorType.IPV4})
    rate: ClassVar[RateLimit] = RateLimit()

    def __init__(self, script: Script, api_key: str | None = None) -> None:
        super().__init__(client=None, api_key=api_key)  # type: ignore[arg-type]
        self.script = script
        self.calls: list[str] = []

    async def fetch(self, ind: Indicator) -> RawResponse:
        self.calls.append(ind.value)
        await asyncio.sleep(0)
        return self.script(ind, len(self.calls))

    def parse(self, ind: Indicator, raw: RawResponse) -> SourceResult:
        return SourceResult(
            source=self.name,
            indicator=ind,
            status=SourceStatus.OK,
            signals=[Signal(source=self.name, name="n", value=raw.data["n"])],
            summary=f"n={raw.data['n']}",
        )


def ok(n: int = 1) -> Script:
    return lambda _i, _c: RawResponse(status_code=200, data={"n": n})


class NoSleep:
    def __init__(self) -> None:
        self.slept: list[float] = []

    async def __call__(self, seconds: float) -> None:
        self.slept.append(seconds)


@pytest.fixture
def cache(tmp_path: Path) -> Cache:
    db = Database(tmp_path / "t.sqlite3")
    yield Cache(db)  # type: ignore[misc]
    db.close()


def runner(*sources: Source, cache: Cache | None = None, **kw: Any) -> Runner:
    kw.setdefault("sleep", NoSleep())
    kw.setdefault("backoff", lambda attempt: 0.01)
    buckets = {s.name: UnlimitedBucket() for s in sources}
    return Runner(sources, cache, buckets=buckets, **kw)


def by_value(results: list[SourceResult]) -> dict[str, SourceResult]:
    return {r.indicator.value: r for r in results}


# --- basics -----------------------------------------------------------------------------------


def test_order_indicators_direct_first() -> None:
    items = [ind("1.1.1.1", derived="x"), ind("2.2.2.2"), ind("3.3.3.3", derived="y")]
    assert [i.value for i in order_indicators(items)] == ["2.2.2.2", "1.1.1.1", "3.3.3.3"]


async def test_streams_one_result_per_supported_pair() -> None:
    src = FakeSource(ok(5))
    items = [ind("1.1.1.1"), ind("example.com", IndicatorType.DOMAIN), ind("2.2.2.2")]
    results = await runner(src).collect(items)
    assert sorted(r.indicator.value for r in results) == ["1.1.1.1", "2.2.2.2"]
    assert all(r.status == SourceStatus.OK and r.signal("n") == 5 for r in results)
    assert all(r.fetched_at is not None and not r.from_cache for r in results)
    assert Runner.plan([src], items) == 2


async def test_no_work_yields_nothing() -> None:
    assert await runner(FakeSource(ok())).collect([]) == []
    assert await Runner([]).collect([ind("1.1.1.1")]) == []


async def test_results_stream_before_run_finishes() -> None:
    gate = asyncio.Event()

    class Slow(FakeSource):
        concurrency = 2

        async def fetch(self, ind: Indicator) -> RawResponse:
            if ind.value == "2.2.2.2":
                await gate.wait()
            return RawResponse(status_code=200, data={"n": 1})

    stream = runner(Slow(ok())).run([ind("1.1.1.1"), ind("2.2.2.2")])
    first = await stream.__anext__()
    assert first.indicator.value == "1.1.1.1"
    gate.set()
    second = await stream.__anext__()
    assert second.indicator.value == "2.2.2.2"
    with pytest.raises(StopAsyncIteration):
        await stream.__anext__()


async def test_derived_indicators_go_last() -> None:
    src = FakeSource(ok())
    src.concurrency = 1  # type: ignore[misc]
    items = [ind("9.9.9.9", derived="u"), ind("1.1.1.1"), ind("2.2.2.2")]
    await runner(src).collect(items)
    assert src.calls == ["1.1.1.1", "2.2.2.2", "9.9.9.9"]


async def test_missing_key_is_skipped() -> None:
    class Keyed(FakeSource):
        key_setting = "FAKE_KEY"

    src = Keyed(ok())
    results = await runner(src).collect([ind("1.1.1.1")])
    assert results[0].status == SourceStatus.SKIPPED_NO_KEY
    assert src.calls == []
    keyed = Keyed(ok(), api_key="k")
    assert (await runner(keyed).collect([ind("1.1.1.1")]))[0].status == SourceStatus.OK


async def test_early_close_cancels_workers() -> None:
    src = FakeSource(ok())
    stream = runner(src).run([ind(f"1.1.1.{i}") for i in range(1, 30)])
    await stream.__anext__()
    await stream.aclose()  # must not hang or warn


# --- errors and retries -----------------------------------------------------------------------


async def test_not_found() -> None:
    def script(_i: Indicator, _c: int) -> RawResponse:
        raise NotFound()

    results = await runner(FakeSource(script)).collect([ind("1.1.1.1")])
    assert results[0].status == SourceStatus.NOT_FOUND
    assert results[0].error is None
    assert results[0].summary == "Not seen by Fake"


async def test_transient_retried_then_succeeds() -> None:
    sleep = NoSleep()

    def script(_i: Indicator, call: int) -> RawResponse:
        if call < 3:
            raise Transient("HTTP 503")
        return RawResponse(status_code=200, data={"n": 1})

    src = FakeSource(script)
    results = await runner(src, sleep=sleep).collect([ind("1.1.1.1")])
    assert results[0].status == SourceStatus.OK
    assert len(src.calls) == 3
    assert sleep.slept == [0.01, 0.01]


async def test_transient_gives_up() -> None:
    def script(_i: Indicator, _c: int) -> RawResponse:
        raise Transient("HTTP 503")

    src = FakeSource(script)
    results = await runner(src, max_retries=2).collect([ind("1.1.1.1")])
    assert results[0].status == SourceStatus.ERROR
    assert "gave up after 3 tries" in (results[0].error or "")
    assert len(src.calls) == 3


async def test_rate_limited_uses_retry_after() -> None:
    sleep = NoSleep()

    def script(_i: Indicator, call: int) -> RawResponse:
        if call == 1:
            raise RateLimited(retry_after=4)
        return RawResponse(status_code=200, data={"n": 1})

    results = await runner(FakeSource(script), sleep=sleep).collect([ind("1.1.1.1")])
    assert results[0].status == SourceStatus.OK
    assert sleep.slept == [4]


async def test_rate_limited_gives_up() -> None:
    def script(_i: Indicator, _c: int) -> RawResponse:
        raise RateLimited(retry_after=1)

    results = await runner(FakeSource(script), max_retries=1).collect([ind("1.1.1.1")])
    assert results[0].status == SourceStatus.RATE_LIMITED


async def test_huge_retry_after_not_waited() -> None:
    sleep = NoSleep()

    def script(_i: Indicator, _c: int) -> RawResponse:
        raise RateLimited(retry_after=3600)

    results = await runner(FakeSource(script), sleep=sleep).collect([ind("1.1.1.1")])
    assert results[0].status == SourceStatus.RATE_LIMITED
    assert "3600" in (results[0].error or "")
    assert sleep.slept == []


async def test_auth_error_stops_the_source() -> None:
    def script(_i: Indicator, _c: int) -> RawResponse:
        raise AuthError("HTTP 401")

    src = FakeSource(script)
    src.concurrency = 1  # type: ignore[misc]
    results = await runner(src).collect([ind("1.1.1.1"), ind("2.2.2.2"), ind("3.3.3.3")])
    assert [r.status for r in results] == [SourceStatus.ERROR] * 3
    assert all("API key" in (r.error or "") for r in results)
    assert len(src.calls) == 1


async def test_bad_input_is_error_without_retry() -> None:
    def script(_i: Indicator, _c: int) -> RawResponse:
        raise BadInput("HTTP 422")

    src = FakeSource(script)
    results = await runner(src).collect([ind("1.1.1.1")])
    assert results[0].status == SourceStatus.ERROR
    assert results[0].error == "HTTP 422"
    assert len(src.calls) == 1


async def test_parser_bug_becomes_error_result() -> None:
    src = FakeSource(lambda _i, _c: RawResponse(status_code=200, data={}))  # no "n": KeyError
    results = await runner(src).collect([ind("1.1.1.1")])
    assert results[0].status == SourceStatus.ERROR
    assert "internal error" in (results[0].error or "")


async def test_quota_exhausted_from_source() -> None:
    def script(i: Indicator, _c: int) -> RawResponse:
        raise QuotaExhausted("daily quota used up")

    src = FakeSource(script)
    src.concurrency = 1  # type: ignore[misc]
    results = await runner(src).collect([ind("1.1.1.1"), ind("2.2.2.2")])
    assert [r.status for r in results] == [SourceStatus.QUOTA_EXHAUSTED] * 2
    assert len(src.calls) == 1


async def test_daily_quota_counted_in_sqlite(cache: Cache) -> None:
    class Limited(FakeSource):
        rate: ClassVar[RateLimit] = RateLimit(per_day=2)
        concurrency = 1

    src = Limited(ok())
    items = [ind(f"1.1.1.{i}") for i in range(1, 5)]
    results = await runner(src, cache=cache).collect(items)
    statuses = [by_value(results)[i.value].status for i in items]
    assert statuses == [SourceStatus.OK] * 2 + [SourceStatus.QUOTA_EXHAUSTED] * 2
    assert len(src.calls) == 2
    assert await cache.quota_used("fake") == 2


# --- cache ---------------------------------------------------------------------------------------


async def test_second_run_served_from_cache(cache: Cache) -> None:
    src = FakeSource(ok(7))
    items = [ind("1.1.1.1"), ind("2.2.2.2")]
    first = await runner(src, cache=cache).collect(items)
    assert not any(r.from_cache for r in first)
    second = await runner(src, cache=cache).collect(items)
    assert all(r.from_cache and r.signal("n") == 7 for r in second)
    assert len(src.calls) == 2


async def test_not_found_is_cached(cache: Cache) -> None:
    def script(_i: Indicator, _c: int) -> RawResponse:
        raise NotFound()

    src = FakeSource(script)
    await runner(src, cache=cache).collect([ind("1.1.1.1")])
    again = await runner(src, cache=cache).collect([ind("1.1.1.1")])
    assert again[0].status == SourceStatus.NOT_FOUND and again[0].from_cache
    assert len(src.calls) == 1


async def test_errors_are_not_cached(cache: Cache) -> None:
    def script(_i: Indicator, call: int) -> RawResponse:
        if call == 1:
            raise BadInput("HTTP 400")
        return RawResponse(status_code=200, data={"n": 1})

    src = FakeSource(script)
    await runner(src, cache=cache).collect([ind("1.1.1.1")])
    again = await runner(src, cache=cache).collect([ind("1.1.1.1")])
    assert again[0].status == SourceStatus.OK and not again[0].from_cache


async def test_refresh_skips_cache_reads_but_writes(cache: Cache) -> None:
    src = FakeSource(ok(1))
    await runner(src, cache=cache).collect([ind("1.1.1.1")])
    src.script = ok(2)
    fresh = await runner(src, cache=cache, read_cache=False).collect([ind("1.1.1.1")])
    assert fresh[0].signal("n") == 2 and not fresh[0].from_cache
    cached = await runner(src, cache=cache).collect([ind("1.1.1.1")])
    assert cached[0].signal("n") == 2 and cached[0].from_cache


async def test_cached_raw_is_parsed_again(cache: Cache) -> None:
    src = FakeSource(ok(3))
    await runner(src, cache=cache).collect([ind("1.1.1.1")])

    class NewParser(FakeSource):
        def parse(self, ind: Indicator, raw: RawResponse) -> SourceResult:
            result = super().parse(ind, raw)
            return result.model_copy(update={"summary": "parser v2"})

    again = await runner(NewParser(ok()), cache=cache).collect([ind("1.1.1.1")])
    assert again[0].summary == "parser v2" and again[0].from_cache


# --- end to end with InternetDB -----------------------------------------------------------------


@respx.mock
async def test_internetdb_end_to_end(cache: Cache) -> None:
    hit = json.loads((FIXTURES / "8.8.8.8.json").read_text(encoding="utf-8"))
    miss = json.loads((FIXTURES / "not_found.json").read_text(encoding="utf-8"))
    r1 = respx.get("https://internetdb.shodan.io/8.8.8.8").respond(200, json=hit)
    r2 = respx.get("https://internetdb.shodan.io/45.33.32.157").respond(404, json=miss)
    items = [
        ind("8.8.8.8"),
        ind("45.33.32.157"),
        ind("evil.example", IndicatorType.DOMAIN),
    ]
    async with httpx.AsyncClient() as client:
        src = InternetDB(client)
        first = by_value(await runner(src, cache=cache).collect(items))
        second = by_value(await runner(src, cache=cache).collect(items))

    assert set(first) == {"8.8.8.8", "45.33.32.157"}
    assert first["8.8.8.8"].status == SourceStatus.OK
    assert first["45.33.32.157"].status == SourceStatus.NOT_FOUND
    assert all(r.from_cache for r in second.values())
    assert second["8.8.8.8"].signal("ports") == [53, 443]
    assert r1.call_count == 1 and r2.call_count == 1


def test_default_buckets_follow_source_rates() -> None:
    from ioc_scanner.engine.ratelimit import TokenBucket

    class Slow(FakeSource):
        rate: ClassVar[RateLimit] = RateLimit(per_minute=4, burst=2)

    runner_ = Runner([])
    bucket = runner_._bucket_for(Slow(ok()))
    assert isinstance(bucket, TokenBucket)
    assert bucket.rate == pytest.approx(4 / 60) and bucket.capacity == 2
    assert isinstance(runner_._bucket_for(FakeSource(ok())), UnlimitedBucket)

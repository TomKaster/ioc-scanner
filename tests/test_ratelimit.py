from __future__ import annotations

import asyncio

import pytest

from ioc_scanner.engine.ratelimit import TokenBucket, UnlimitedBucket, backoff_delay


class FakeClock:
    """A clock that only moves when the bucket sleeps."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds
        await asyncio.sleep(0)


def make(clock: FakeClock, rate: float, capacity: float = 1) -> TokenBucket:
    return TokenBucket(rate, capacity, clock=clock, sleep=clock.sleep)


async def test_burst_then_steady_rate() -> None:
    clock = FakeClock()
    bucket = make(clock, rate=2, capacity=3)  # 2/s, burst 3
    times = []
    for _ in range(7):
        await bucket.acquire()
        times.append(clock.now - 1000)
    assert times[:3] == [0, 0, 0]
    assert times[3:] == pytest.approx([0.5, 1.0, 1.5, 2.0])


async def test_per_minute_factory() -> None:
    clock = FakeClock()
    bucket = TokenBucket.per_minute(4, clock=clock, sleep=clock.sleep)  # VT: 4/min
    for _ in range(3):
        await bucket.acquire()
    assert clock.now - 1000 == pytest.approx(30.0)


async def test_refills_while_idle_up_to_capacity() -> None:
    clock = FakeClock()
    bucket = make(clock, rate=1, capacity=2)
    await bucket.acquire()
    await bucket.acquire()
    clock.now += 100  # long idle: refill caps at 2
    start = clock.now
    for _ in range(3):
        await bucket.acquire()
    assert clock.now - start == pytest.approx(1.0)


async def test_concurrent_waiters_are_spaced() -> None:
    clock = FakeClock()
    bucket = make(clock, rate=1)
    done: list[float] = []

    async def take(i: int) -> None:
        await bucket.acquire()
        done.append(clock.now - 1000)

    await asyncio.gather(*(take(i) for i in range(4)))
    assert done == pytest.approx([0, 1, 2, 3])


async def test_block_for_pauses_and_empties() -> None:
    clock = FakeClock()
    bucket = make(clock, rate=1, capacity=5)
    await bucket.acquire()
    bucket.block_for(10)
    await bucket.acquire()
    # Waits out the block, then one token's refill (the bucket restarts empty).
    assert clock.now - 1000 == pytest.approx(11.0)


async def test_shorter_block_does_not_shorten_longer_one() -> None:
    clock = FakeClock()
    bucket = make(clock, rate=10)
    bucket.block_for(10)
    bucket.block_for(2)
    await bucket.acquire()
    assert clock.now - 1000 >= 10


def test_bad_parameters() -> None:
    with pytest.raises(ValueError):
        TokenBucket(0)
    with pytest.raises(ValueError):
        TokenBucket(1, capacity=0.5)


async def test_unlimited_never_waits() -> None:
    bucket = UnlimitedBucket()
    for _ in range(100):
        await bucket.acquire()
    bucket.block_for(5)


def test_backoff_grows_and_caps() -> None:
    assert backoff_delay(0, rand=lambda: 0.0) == 0.5
    assert backoff_delay(0, rand=lambda: 1.0) == 1.0
    assert backoff_delay(3, rand=lambda: 1.0) == 8.0
    assert backoff_delay(20, rand=lambda: 1.0) == 30.0
    assert backoff_delay(20, rand=lambda: 0.0) == 15.0

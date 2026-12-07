"""Async token bucket (one per source) and the retry backoff schedule.

The clock and the sleep function are injectable so tests can run against a fake clock.
"""

from __future__ import annotations

import asyncio
import random
import time
from collections.abc import Awaitable, Callable

Clock = Callable[[], float]
Sleep = Callable[[float], Awaitable[None]]


class TokenBucket:
    """``rate`` tokens per second up to ``capacity``. ``acquire`` waits for a token.

    Waiters are served in arrival order: the lock is held while waiting, so a later caller
    can't take a token an earlier one is waiting for. ``block_for`` pauses the bucket (used
    when a source answers 429 with ``Retry-After``).
    """

    def __init__(
        self,
        rate: float,
        capacity: float = 1,
        *,
        clock: Clock = time.monotonic,
        sleep: Sleep = asyncio.sleep,
    ) -> None:
        if rate <= 0:
            raise ValueError("rate must be positive")
        if capacity < 1:
            raise ValueError("capacity must be at least 1")
        self.rate = rate
        self.capacity = float(capacity)
        self._clock = clock
        self._sleep = sleep
        self._tokens = float(capacity)
        self._updated = clock()
        self._blocked_until = 0.0
        self._lock = asyncio.Lock()

    @classmethod
    def per_minute(
        cls,
        per_minute: float,
        burst: int = 1,
        *,
        clock: Clock = time.monotonic,
        sleep: Sleep = asyncio.sleep,
    ) -> TokenBucket:
        return cls(per_minute / 60.0, burst, clock=clock, sleep=sleep)

    def _refill(self) -> None:
        now = self._clock()
        if now > self._updated:
            self._tokens = min(self.capacity, self._tokens + (now - self._updated) * self.rate)
            self._updated = now

    async def acquire(self) -> None:
        async with self._lock:
            while True:
                now = self._clock()
                if now < self._blocked_until:
                    await self._sleep(self._blocked_until - now)
                    continue
                self._refill()
                if self._tokens >= 1:
                    self._tokens -= 1
                    return
                await self._sleep((1 - self._tokens) / self.rate)

    def block_for(self, seconds: float) -> None:
        """Hand out no tokens for ``seconds`` and start from an empty bucket afterwards."""
        until = self._clock() + max(0.0, seconds)
        if until > self._blocked_until:
            self._blocked_until = until
            self._tokens = 0.0
            self._updated = until


class UnlimitedBucket:
    """Stand-in for sources without a per-minute limit."""

    async def acquire(self) -> None:
        return None

    def block_for(self, seconds: float) -> None:
        return None


def backoff_delay(
    attempt: int,
    *,
    base: float = 1.0,
    cap: float = 30.0,
    rand: Callable[[], float] = random.random,
) -> float:
    """Exponential backoff with "equal jitter": a random delay between half and all of
    ``min(cap, base * 2**attempt)``, so retries spread out but never fire instantly."""
    window = min(cap, base * (2**attempt))
    return window / 2 + rand() * window / 2

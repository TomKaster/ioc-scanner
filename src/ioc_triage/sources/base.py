"""The ``Source`` plugin interface and the typed errors sources raise.

A source does HTTP in ``fetch`` and pure parsing in ``parse``. It never sleeps or retries:
the runner owns retries, backoff, rate limiting, quotas and caching.
"""

from __future__ import annotations

import email.utils
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar

import httpx
from pydantic import BaseModel

from ioc_triage.models import Indicator, IndicatorType, SourceResult, SourceStatus

# --- errors -------------------------------------------------------------------------------


class SourceError(Exception):
    """Base class for every error a source raises from ``fetch``."""


class AuthError(SourceError):
    """The key is missing, wrong or not allowed (HTTP 401/403). Not retried."""


class NotFound(SourceError):
    """The source has no data on the indicator. Becomes status ``not_found``, not an error."""

    def __init__(self, raw: RawResponse | None = None) -> None:
        super().__init__("not found")
        self.raw = raw


class RateLimited(SourceError):
    """Too many requests (HTTP 429). Retried after ``retry_after`` seconds if given."""

    def __init__(self, message: str = "rate limited", retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


class QuotaExhausted(SourceError):
    """The source's daily (or longer) quota is used up. The rest of the run skips the source."""


class Transient(SourceError):
    """Timeout, connection failure or 5xx. Retried with backoff."""


class BadInput(SourceError):
    """The source rejected the indicator (other 4xx). Not retried."""


# --- policy objects ------------------------------------------------------------------------


@dataclass(frozen=True)
class RateLimit:
    """``per_minute`` feeds the token bucket (``None`` = unlimited); ``burst`` is its
    capacity. ``per_day`` is a quota counted in SQLite across processes (``None`` = none)."""

    per_minute: float | None = None
    per_day: int | None = None
    burst: int = 1


@dataclass(frozen=True)
class TTLPolicy:
    """How long a cached answer stays fresh. Errors are never cached."""

    hit: timedelta = timedelta(hours=24)
    not_found: timedelta = timedelta(hours=6)


class RawResponse(BaseModel):
    """What ``fetch`` returns and the cache stores: the HTTP status and the decoded JSON."""

    status_code: int
    data: Any = None


# --- the interface ---------------------------------------------------------------------------


class Source(ABC):
    name: ClassVar[str]
    display_name: ClassVar[str]
    supports: ClassVar[frozenset[IndicatorType]]
    key_setting: ClassVar[str | None] = None
    rate: ClassVar[RateLimit] = RateLimit()
    ttl: ClassVar[TTLPolicy] = TTLPolicy()
    concurrency: ClassVar[int] = 4

    def __init__(self, client: httpx.AsyncClient, api_key: str | None = None) -> None:
        self.client = client
        self.api_key = api_key

    def enabled(self) -> bool:
        """False when the source needs a key and none was given."""
        return self.key_setting is None or bool(self.api_key)

    def supports_indicator(self, ind: Indicator) -> bool:
        return ind.type in self.supports

    def link(self, ind: Indicator) -> str | None:
        """The page an analyst would open for this indicator, if the source has one."""
        return None

    @abstractmethod
    async def fetch(self, ind: Indicator) -> RawResponse:
        """Do the HTTP request. Raise ``SourceError`` subclasses, never sleep or retry."""

    @abstractmethod
    def parse(self, ind: Indicator, raw: RawResponse) -> SourceResult:
        """Turn a successful response into a result with signals. Must be pure."""

    def not_found_result(self, ind: Indicator) -> SourceResult:
        return SourceResult(
            source=self.name,
            indicator=ind,
            status=SourceStatus.NOT_FOUND,
            summary=f"Not seen by {self.display_name}",
            link=self.link(ind),
        )

    # --- helpers for subclasses ----------------------------------------------------------

    async def _get_json(self, url: str, **kwargs: Any) -> RawResponse:
        """GET ``url`` and map the outcome onto the typed errors."""
        try:
            resp = await self.client.get(url, **kwargs)
        except httpx.TimeoutException as exc:
            raise Transient(f"timed out: {exc.__class__.__name__}") from exc
        except httpx.TransportError as exc:
            raise Transient(f"connection failed: {exc}") from exc
        return raise_for_status(resp)


def raise_for_status(resp: httpx.Response) -> RawResponse:
    """Map an HTTP response onto ``RawResponse`` or a typed ``SourceError``."""
    try:
        data: Any = resp.json()
    except ValueError:
        data = None
    raw = RawResponse(status_code=resp.status_code, data=data)
    code = resp.status_code
    if 200 <= code < 300:
        if data is None:
            raise Transient(f"HTTP {code} with a body that is not JSON")
        return raw
    if code in (401, 403):
        raise AuthError(f"HTTP {code}")
    if code == 404:
        raise NotFound(raw)
    if code == 429:
        raise RateLimited(f"HTTP {code}", parse_retry_after(resp.headers.get("Retry-After")))
    if code >= 500:
        raise Transient(f"HTTP {code}")
    raise BadInput(f"HTTP {code}")


def parse_retry_after(value: str | None, now: datetime | None = None) -> float | None:
    """``Retry-After`` is either seconds or an HTTP date. Returns seconds, or ``None``."""
    if not value:
        return None
    value = value.strip()
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        when = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return max(0.0, (when - (now or datetime.now(UTC))).total_seconds())

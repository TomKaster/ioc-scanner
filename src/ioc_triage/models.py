"""Core data models. ``Reason``, ``Verdict`` and ``Run`` arrive with the verdict engine (M5)."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class IndicatorType(StrEnum):
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"


class Indicator(BaseModel):
    """One indicator of compromise found in input text.

    ``value`` is normalized (hashes and domains lowercased, domains IDNA-encoded with no
    trailing dot, URLs refanged with the full path, query and fragment kept). ``original`` is the
    text as it appeared, possibly defanged. ``derived_from`` holds the value of the indicator this
    one was derived from (an email's domain, a URL's host), or ``None`` for direct indicators.
    """

    model_config = ConfigDict(frozen=True)

    type: IndicatorType
    value: str
    original: str
    derived_from: str | None = None

    @property
    def key(self) -> tuple[IndicatorType, str]:
        return (self.type, self.value)


class SourceStatus(StrEnum):
    """Outcome of looking up one indicator in one source."""

    OK = "ok"
    NOT_FOUND = "not_found"
    SKIPPED_NO_KEY = "skipped_no_key"
    UNSUPPORTED = "unsupported"
    RATE_LIMITED = "rate_limited"
    QUOTA_EXHAUSTED = "quota_exhausted"
    ERROR = "error"


SignalValue = bool | int | float | str | list[int] | list[str]


class Signal(BaseModel):
    """A normalized fact from a source that a verdict rule can test, for example
    ``Signal(source="internetdb", name="port_count", value=3)``. Rules never see raw JSON."""

    model_config = ConfigDict(frozen=True)

    source: str
    name: str
    value: SignalValue


class SourceResult(BaseModel):
    """What one source said about one indicator."""

    source: str
    indicator: Indicator
    status: SourceStatus
    signals: list[Signal] = Field(default_factory=list)
    summary: str = ""
    link: str | None = None
    raw: Any = None
    fetched_at: datetime | None = None
    from_cache: bool = False
    error: str | None = None
    # Set when the source was sent something other than ``indicator.value`` (a stripped URL).
    queried_as: str | None = None

    def signal(self, name: str) -> SignalValue | None:
        for sig in self.signals:
            if sig.name == name:
                return sig.value
        return None

"""Shared base for the abuse.ch sources, URLhaus and MalwareBazaar.

Both need the free ``ABUSECH_AUTH_KEY`` (header ``Auth-Key``) and are "fair use": heavy use can
bring a block of up to 72 hours, so both run slowly. Answers carry ``query_status``.
"""

from __future__ import annotations

from typing import Any, ClassVar

from ioc_scanner.sources.base import (
    RateLimit,
    RawResponse,
    Source,
)

_FAIR_USE = RateLimit(per_minute=20, burst=2)


def _str(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _str_list(value: Any) -> list[str]:
    return [str(v) for v in value if v] if isinstance(value, list) else []


def _listed_blacklists(value: Any) -> list[str]:
    """URLhaus ``blacklists`` maps a list name to a status such as ``"not listed"``."""
    if not isinstance(value, dict):
        return []
    return sorted(k for k, v in value.items() if isinstance(v, str) and v != "not listed")


class AbuseChSource(Source):
    key_setting: ClassVar[str | None] = "ABUSECH_AUTH_KEY"
    rate: ClassVar[RateLimit] = _FAIR_USE
    concurrency: ClassVar[int] = 1

    def _headers(self) -> dict[str, str]:
        return {"Auth-Key": self.api_key or "", "Accept": "application/json"}

    @staticmethod
    def _status(raw: RawResponse) -> str:
        data = raw.data if isinstance(raw.data, dict) else {}
        # URLhaus's own sample response once spelled it "query_staus".
        return str(data.get("query_status") or data.get("query_staus") or "")

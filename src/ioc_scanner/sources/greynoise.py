"""GreyNoise Community API: is an IPv4 address mass-scanning the internet ("noise"), or a known
benign business service ("RIOT")? Works without a key (about 10 lookups a day); a free key from
a business-email account raises that to 50 a week.

``GET https://api.greynoise.io/v3/community/{ip}``, header ``key`` when configured. A 404 means
"not observed" and still carries ``noise: false, riot: false``. Running out of lookups is
reported as ``quota_exhausted`` for the rest of the run (decision 8).
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any, ClassVar

import httpx

from ioc_scanner.models import Indicator, IndicatorType, Signal, SourceResult, SourceStatus
from ioc_scanner.sources.base import (
    AuthError,
    BadInput,
    NotFound,
    QuotaExhausted,
    RateLimit,
    RawResponse,
    Source,
    Transient,
    TTLPolicy,
)

API = "https://api.greynoise.io/v3/community"


class GreyNoise(Source):
    name: ClassVar[str] = "greynoise"
    display_name: ClassVar[str] = "GreyNoise"
    supports: ClassVar[frozenset[IndicatorType]] = frozenset({IndicatorType.IPV4})
    key_setting: ClassVar[str | None] = "GREYNOISE_API_KEY"
    rate: ClassVar[RateLimit] = RateLimit(per_minute=10, burst=2)
    # The daily or weekly allowance is tiny: keep every answer for a day.
    ttl: ClassVar[TTLPolicy] = TTLPolicy(hit=timedelta(days=1), not_found=timedelta(days=1))
    concurrency: ClassVar[int] = 1

    def enabled(self) -> bool:
        return True  # keyless mode works; a key only raises the allowance

    def link(self, ind: Indicator) -> str | None:
        return f"https://viz.greynoise.io/ip/{ind.value}"

    async def fetch(self, ind: Indicator) -> RawResponse:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["key"] = self.api_key
        try:
            resp = await self.client.get(f"{API}/{ind.value}", headers=headers)
        except httpx.TimeoutException as exc:
            raise Transient(f"timed out: {exc.__class__.__name__}") from exc
        except httpx.TransportError as exc:
            raise Transient(f"connection failed: {exc}") from exc
        try:
            data: Any = resp.json()
        except ValueError:
            data = None
        status = resp.status_code
        message = str(data.get("message")) if isinstance(data, dict) and data.get("message") else ""
        if status == 200 and isinstance(data, dict):
            return RawResponse(status_code=status, data=data)
        if status == 404:
            raise NotFound(RawResponse(status_code=status, data=data))
        if status in (401, 403):
            raise AuthError(message or f"HTTP {status}")
        if status == 429:
            raise QuotaExhausted(
                "GreyNoise lookup allowance used up"
                + ("" if self.api_key else " (keyless mode allows about 10 a day)")
            )
        if status >= 500 or status == 200:
            raise Transient(message or f"HTTP {status}")
        raise BadInput(message or f"HTTP {status}")

    def not_found_result(self, ind: Indicator) -> SourceResult:
        result = super().not_found_result(ind)
        return result.model_copy(
            update={
                "summary": "not observed scanning the internet; not a known benign service",
                "signals": [
                    Signal(source=self.name, name="noise", value=False),
                    Signal(source=self.name, name="riot", value=False),
                ],
            }
        )

    def parse(self, ind: Indicator, raw: RawResponse) -> SourceResult:
        data: dict[str, Any] = raw.data if isinstance(raw.data, dict) else {}
        noise = data.get("noise") is True
        riot = data.get("riot") is True
        signals = [
            Signal(source=self.name, name="noise", value=noise),
            Signal(source=self.name, name="riot", value=riot),
        ]
        classification = data.get("classification")
        name = data.get("name")
        last_seen = data.get("last_seen")
        if isinstance(classification, str) and classification:
            signals.append(Signal(source=self.name, name="classification", value=classification))
        if isinstance(name, str) and name and name != "unknown":
            signals.append(Signal(source=self.name, name="name", value=name))
        if isinstance(last_seen, str) and last_seen:
            signals.append(Signal(source=self.name, name="last_seen", value=last_seen))

        parts: list[str] = []
        if riot:
            parts.append(f"known benign service{f': {name}' if isinstance(name, str) else ''}")
        if noise:
            parts.append(f"internet scanner, classified {classification or 'unknown'}")
            if isinstance(last_seen, str) and last_seen:
                parts.append(f"last seen {last_seen}")
        if not parts:
            parts.append(str(data.get("message") or "no noise or RIOT data"))
        link = data.get("link") if isinstance(data.get("link"), str) else self.link(ind)
        return SourceResult(
            source=self.name,
            indicator=ind,
            status=SourceStatus.OK,
            signals=signals,
            summary="; ".join(parts),
            link=link,
            raw=raw.data,
        )

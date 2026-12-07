"""AbuseIPDB v2 ``/check``: community abuse reports for an IP. Needs ``ABUSEIPDB_API_KEY``.

Free key: 1,000 checks/day. Without ``Accept: application/json`` the API answers in HTML.
Errors come as ``{"errors": [{"detail", "status"}]}``. AbuseIPDB answers every valid IP, so
"no reports" is an ``ok`` result with ``total_reports == 0``, never ``not_found``.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any, ClassVar
from urllib.parse import quote

import httpx

from ioc_scanner.models import Indicator, IndicatorType, Signal, SourceResult, SourceStatus
from ioc_scanner.sources.base import (
    AuthError,
    BadInput,
    QuotaExhausted,
    RateLimit,
    RateLimited,
    RawResponse,
    Source,
    Transient,
    TTLPolicy,
    parse_retry_after,
)

CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
MAX_AGE_DAYS = 90


def _error_detail(data: Any, status: int) -> str:
    if isinstance(data, dict) and isinstance(data.get("errors"), list) and data["errors"]:
        first = data["errors"][0]
        if isinstance(first, dict) and first.get("detail"):
            return str(first["detail"])
    return f"HTTP {status}"


class AbuseIPDB(Source):
    name: ClassVar[str] = "abuseipdb"
    display_name: ClassVar[str] = "AbuseIPDB"
    supports: ClassVar[frozenset[IndicatorType]] = frozenset(
        {IndicatorType.IPV4, IndicatorType.IPV6}
    )
    key_setting: ClassVar[str | None] = "ABUSEIPDB_API_KEY"
    rate: ClassVar[RateLimit] = RateLimit(per_minute=60, per_day=1000, burst=3)
    ttl: ClassVar[TTLPolicy] = TTLPolicy(hit=timedelta(hours=12), not_found=timedelta(hours=6))
    concurrency: ClassVar[int] = 2

    def link(self, ind: Indicator) -> str | None:
        return f"https://www.abuseipdb.com/check/{quote(ind.value, safe='')}"

    async def fetch(self, ind: Indicator) -> RawResponse:
        try:
            resp = await self.client.get(
                CHECK_URL,
                params={"ipAddress": ind.value, "maxAgeInDays": str(MAX_AGE_DAYS)},
                headers={"Key": self.api_key or "", "Accept": "application/json"},
            )
        except httpx.TimeoutException as exc:
            raise Transient(f"timed out: {exc.__class__.__name__}") from exc
        except httpx.TransportError as exc:
            raise Transient(f"connection failed: {exc}") from exc
        return self.check(resp)

    @staticmethod
    def check(resp: httpx.Response) -> RawResponse:
        try:
            data: Any = resp.json()
        except ValueError:
            data = None
        status = resp.status_code
        if 200 <= status < 300:
            if not isinstance(data, dict) or not isinstance(data.get("data"), dict):
                raise Transient(f"HTTP {status} without the expected JSON body")
            return RawResponse(status_code=status, data=data)
        detail = _error_detail(data, status)
        if status in (401, 403):
            raise AuthError(detail)
        if status == 429:
            # The daily limit shows as no requests remaining; anything else is a burst limit.
            if resp.headers.get("X-RateLimit-Remaining") == "0":
                raise QuotaExhausted(f"AbuseIPDB daily limit reached ({detail})")
            raise RateLimited(detail, parse_retry_after(resp.headers.get("Retry-After")))
        if status >= 500:
            raise Transient(detail)
        raise BadInput(detail)

    def parse(self, ind: Indicator, raw: RawResponse) -> SourceResult:
        data = raw.data.get("data", {}) if isinstance(raw.data, dict) else {}
        if not isinstance(data, dict):
            data = {}

        signals: list[Signal] = []

        def sig(name: str, value: Any) -> None:
            if value is not None:
                signals.append(Signal(source=self.name, name=name, value=value))

        score = data.get("abuseConfidenceScore")
        score = score if isinstance(score, int) and not isinstance(score, bool) else 0
        reports = data.get("totalReports")
        reports = reports if isinstance(reports, int) and not isinstance(reports, bool) else 0
        users = data.get("numDistinctUsers")
        sig("confidence", score)
        sig("total_reports", reports)
        if isinstance(users, int) and not isinstance(users, bool):
            sig("distinct_users", users)
        for field, name in (("isWhitelisted", "is_whitelisted"), ("isTor", "is_tor")):
            if isinstance(data.get(field), bool):
                sig(name, data[field])
        for field, name in (
            ("usageType", "usage_type"),
            ("countryCode", "country"),
            ("isp", "isp"),
            ("lastReportedAt", "last_reported_at"),
        ):
            if isinstance(data.get(field), str) and data[field]:
                sig(name, data[field])

        if reports:
            head = f"confidence {score}%, {reports} report(s)"
            if isinstance(users, int) and users:
                head += f" from {users} user(s)"
        else:
            head = f"confidence {score}%, no reports in {MAX_AGE_DAYS} days"
        parts = [head]
        if data.get("isTor") is True:
            parts.append("Tor exit node")
        if data.get("isWhitelisted") is True:
            parts.append("whitelisted")
        if isinstance(data.get("usageType"), str) and data["usageType"]:
            parts.append(data["usageType"])

        return SourceResult(
            source=self.name,
            indicator=ind,
            status=SourceStatus.OK,
            signals=signals,
            summary="; ".join(parts),
            link=self.link(ind),
            raw=raw.data,
        )

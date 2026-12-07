"""Shodan InternetDB: open ports, hostnames, tags, CPEs and CVEs for an IP. No key needed.

``GET https://internetdb.shodan.io/{ip}``. A 404 with ``{"detail": "No information available"}``
means "not seen". Data updates weekly. Free for non-commercial use only.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any, ClassVar
from urllib.parse import quote

from ioc_scanner.models import Indicator, IndicatorType, Signal, SourceResult, SourceStatus
from ioc_scanner.sources.base import RateLimit, RawResponse, Source, TTLPolicy

BASE_URL = "https://internetdb.shodan.io"


def _str_list(value: Any) -> list[str]:
    return [str(v) for v in value] if isinstance(value, list) else []


def _int_list(value: Any) -> list[int]:
    if not isinstance(value, list):
        return []
    return sorted({v for v in value if isinstance(v, int) and not isinstance(v, bool)})


def _preview(items: list[str], limit: int = 3) -> str:
    shown = ", ".join(items[:limit])
    return shown + (f" (+{len(items) - limit} more)" if len(items) > limit else "")


class InternetDB(Source):
    name: ClassVar[str] = "internetdb"
    display_name: ClassVar[str] = "Shodan InternetDB"
    supports: ClassVar[frozenset[IndicatorType]] = frozenset(
        {IndicatorType.IPV4, IndicatorType.IPV6}
    )
    key_setting: ClassVar[str | None] = None
    # No published limit: stay polite at one request a second with a small burst.
    rate: ClassVar[RateLimit] = RateLimit(per_minute=60, burst=3)
    # Shodan refreshes InternetDB weekly.
    ttl: ClassVar[TTLPolicy] = TTLPolicy(hit=timedelta(days=7), not_found=timedelta(days=1))

    def link(self, ind: Indicator) -> str | None:
        return f"https://www.shodan.io/host/{quote(ind.value, safe='')}"

    async def fetch(self, ind: Indicator) -> RawResponse:
        return await self._get_json(
            f"{BASE_URL}/{quote(ind.value, safe='')}", headers={"Accept": "application/json"}
        )

    def parse(self, ind: Indicator, raw: RawResponse) -> SourceResult:
        data = raw.data if isinstance(raw.data, dict) else {}
        ports = _int_list(data.get("ports"))
        vulns = sorted(_str_list(data.get("vulns")))
        tags = _str_list(data.get("tags"))
        hostnames = _str_list(data.get("hostnames"))
        cpes = _str_list(data.get("cpes"))

        def sig(name: str, value: Any) -> Signal:
            return Signal(source=self.name, name=name, value=value)

        signals = [
            sig("port_count", len(ports)),
            sig("ports", ports),
            sig("vuln_count", len(vulns)),
            sig("vulns", vulns),
            sig("tags", tags),
            sig("hostnames", hostnames),
            sig("cpes", cpes),
        ]

        parts = [f"ports {_preview([str(p) for p in ports], 6)}" if ports else "no open ports"]
        if vulns:
            parts.append(f"{len(vulns)} CVE(s): {_preview(vulns)}")
        if tags:
            parts.append(f"tags: {', '.join(tags)}")
        if hostnames:
            parts.append(f"hostnames: {_preview(hostnames, 2)}")

        return SourceResult(
            source=self.name,
            indicator=ind,
            status=SourceStatus.OK,
            signals=signals,
            summary="; ".join(parts),
            link=self.link(ind),
            raw=raw.data,
        )

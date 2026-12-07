"""URLhaus: malicious URLs, the hosts serving them, and the payloads they deliver.
Needs ``ABUSECH_AUTH_KEY``. Endpoints ``/v1/url/``, ``/v1/host/`` and ``/v1/payload/``."""

from __future__ import annotations

from datetime import timedelta
from typing import Any, ClassVar

from ioc_scanner.models import Indicator, IndicatorType, Signal, SourceResult, SourceStatus
from ioc_scanner.sources.abusech import AbuseChSource, _listed_blacklists, _str, _str_list
from ioc_scanner.sources.base import BadInput, NotFound, RawResponse, Transient, TTLPolicy

URLHAUS_API = "https://urlhaus-api.abuse.ch/v1"


class URLhaus(AbuseChSource):
    name: ClassVar[str] = "urlhaus"
    display_name: ClassVar[str] = "URLhaus"
    supports: ClassVar[frozenset[IndicatorType]] = frozenset(
        {
            IndicatorType.URL,
            IndicatorType.DOMAIN,
            IndicatorType.IPV4,
            IndicatorType.MD5,
            IndicatorType.SHA256,
        }
    )
    # A URL's online/offline status changes quickly.
    ttl: ClassVar[TTLPolicy] = TTLPolicy(hit=timedelta(hours=6), not_found=timedelta(hours=6))

    def link(self, ind: Indicator) -> str | None:
        if ind.type in (IndicatorType.DOMAIN, IndicatorType.IPV4):
            return f"https://urlhaus.abuse.ch/host/{ind.value}/"
        if ind.type in (IndicatorType.MD5, IndicatorType.SHA256):
            return f"https://urlhaus.abuse.ch/browse.php?search={ind.value}"
        return None

    async def fetch(self, ind: Indicator) -> RawResponse:
        value = self.query_value(ind)
        if ind.type == IndicatorType.URL:
            path, form = "url/", {"url": value}
        elif ind.type in (IndicatorType.DOMAIN, IndicatorType.IPV4):
            path, form = "host/", {"host": value}
        elif ind.type == IndicatorType.MD5:
            path, form = "payload/", {"md5_hash": value}
        elif ind.type == IndicatorType.SHA256:
            path, form = "payload/", {"sha256_hash": value}
        else:
            raise BadInput(f"URLhaus can't look up {ind.type}")
        raw = await self._post_form(f"{URLHAUS_API}/{path}", form, headers=self._headers())
        status = self._status(raw)
        if status == "ok":
            return raw
        if status == "no_results":
            raise NotFound(raw)
        if status.startswith("invalid_"):
            raise BadInput(f"URLhaus: {status}")
        raise Transient(f"URLhaus: unexpected query_status {status!r}")

    def parse(self, ind: Indicator, raw: RawResponse) -> SourceResult:
        data: dict[str, Any] = raw.data if isinstance(raw.data, dict) else {}
        signals: list[Signal] = [Signal(source=self.name, name="listed", value=True)]

        def sig(name: str, value: Any) -> None:
            if value is not None and value != []:
                signals.append(Signal(source=self.name, name=name, value=value))

        blacklists = _listed_blacklists(data.get("blacklists"))
        sig("blacklists", blacklists)
        parts: list[str] = []

        if ind.type == IndicatorType.URL:
            url_status = _str(data.get("url_status"))
            threat = _str(data.get("threat"))
            tags = _str_list(data.get("tags"))
            payloads = data.get("payloads")
            sig("url_status", url_status)
            sig("threat", threat)
            sig("tags", tags)
            if isinstance(payloads, list):
                sig("payload_count", len(payloads))
            parts.append(f"listed: {threat or 'malicious URL'}, {url_status or 'status unknown'}")
            if tags:
                parts.append(f"tags: {', '.join(tags[:5])}")
        elif ind.type in (IndicatorType.DOMAIN, IndicatorType.IPV4):
            raw_urls = data.get("urls")
            urls: list[dict[str, Any]] = (
                [u for u in raw_urls if isinstance(u, dict)] if isinstance(raw_urls, list) else []
            )
            reported = data.get("url_count")
            count = (
                int(reported)
                if isinstance(reported, (int, str)) and str(reported).isdigit()
                else len(urls)
            )
            online = len([u for u in urls if u.get("url_status") == "online"])
            tags = sorted({t for u in urls for t in _str_list(u.get("tags"))})
            sig("url_count", count)
            sig("online_count", online)
            sig("tags", tags)
            sig("first_seen", _str(data.get("firstseen")))
            parts.append(f"host listed with {count} malicious URL(s), {online} online")
            if tags:
                parts.append(f"tags: {', '.join(tags[:5])}")
        else:
            signature = _str(data.get("signature"))
            sig("signature", signature)
            sig("file_type", _str(data.get("file_type")))
            sig("first_seen", _str(data.get("firstseen")))
            served = data.get("url_count")
            parts.append(f"payload listed{f': {signature}' if signature else ''}")
            if isinstance(served, (int, str)) and str(served).isdigit():
                sig("url_count", int(served))
                parts.append(f"served from {int(served)} URL(s)")
        if blacklists:
            parts.append(f"on {', '.join(blacklists)}")

        link = _str(data.get("urlhaus_reference")) or self.link(ind)
        return SourceResult(
            source=self.name,
            indicator=ind,
            status=SourceStatus.OK,
            signals=signals,
            summary="; ".join(parts),
            link=link,
            raw=raw.data,
        )

"""RDAP: domain registration date (age), registrar and status. No key.

The IANA bootstrap (``https://data.iana.org/rdap/dns.json``) maps a TLD to its registry's RDAP
base URL; it is cached on disk for 24 hours. Lookups go to the registrable domain
(``a.b.example.co.uk`` -> ``example.co.uk``). Some TLDs (de, cn, jp, ru, it, es, io, co, ...)
have no RDAP service: those come back ``unsupported`` ("age unknown"), and the verdict rules
fall back to VirusTotal's ``creation_date``.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar

import httpx
import platformdirs

from ioc_scanner.extract import registrable_domain
from ioc_scanner.models import Indicator, IndicatorType, Signal, SourceResult, SourceStatus
from ioc_scanner.sources.base import (
    BadInput,
    RateLimit,
    RawResponse,
    Source,
    Transient,
    TTLPolicy,
    Unsupported,
    raise_for_status,
)

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
BOOTSTRAP_MAX_AGE = 24 * 3600
CACHE_DIR_ENV_VAR = "IOC_SCANNER_CACHE_DIR"


def cache_dir() -> Path:
    override = os.environ.get(CACHE_DIR_ENV_VAR)
    if override:
        return Path(override).expanduser()
    return Path(platformdirs.user_cache_dir("ioc-scanner", appauthor=False))


def _now() -> datetime:
    return datetime.now(UTC)


def _parse_date(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=UTC)


def _services(bootstrap: Any) -> dict[str, str]:
    """TLD -> RDAP base URL from the IANA bootstrap JSON."""
    out: dict[str, str] = {}
    services = bootstrap.get("services") if isinstance(bootstrap, dict) else None
    for entry in services if isinstance(services, list) else []:
        if not (isinstance(entry, list) and len(entry) >= 2):
            continue
        tlds, urls = entry[0], entry[1]
        if not (isinstance(tlds, list) and isinstance(urls, list) and urls):
            continue
        base = next((u for u in urls if isinstance(u, str) and u.startswith("https://")), None)
        base = base or next((u for u in urls if isinstance(u, str)), None)
        if base:
            for tld in tlds:
                if isinstance(tld, str):
                    out[tld.lower()] = base
    return out


def _registrar(data: dict[str, Any]) -> str | None:
    for entity in data.get("entities") or []:
        if not isinstance(entity, dict) or "registrar" not in (entity.get("roles") or []):
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
            for item in vcard[1]:
                if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                    return str(item[3])
    return None


class RDAP(Source):
    name: ClassVar[str] = "rdap"
    display_name: ClassVar[str] = "RDAP"
    supports: ClassVar[frozenset[IndicatorType]] = frozenset({IndicatorType.DOMAIN})
    key_setting: ClassVar[str | None] = None
    rate: ClassVar[RateLimit] = RateLimit(per_minute=30, burst=3)
    ttl: ClassVar[TTLPolicy] = TTLPolicy(hit=timedelta(days=7), not_found=timedelta(days=1))
    concurrency: ClassVar[int] = 2

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._bootstrap: dict[str, str] | None = None
        self._lock = asyncio.Lock()

    def query_value(self, ind: Indicator) -> str:
        return registrable_domain(ind.value) or ind.value

    def link(self, ind: Indicator) -> str | None:
        return f"https://lookup.icann.org/en/lookup?name={self.query_value(ind)}"

    # --- bootstrap --------------------------------------------------------------------------

    async def services(self) -> dict[str, str]:
        async with self._lock:
            if self._bootstrap is None:
                self._bootstrap = _services(await self._load_bootstrap())
            return self._bootstrap

    async def _load_bootstrap(self) -> Any:
        path = cache_dir() / "rdap-dns.json"
        cached: Any = None
        if path.exists():
            try:
                cached = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                cached = None
            fresh = time.time() - path.stat().st_mtime < BOOTSTRAP_MAX_AGE
            if cached is not None and fresh:
                return cached
        try:
            resp = await self.client.get(BOOTSTRAP_URL, follow_redirects=True)
            resp.raise_for_status()
            data = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            if cached is not None:
                return cached  # stale beats nothing
            raise Transient(f"RDAP bootstrap unavailable: {exc}") from exc
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data), encoding="utf-8")
        except OSError:
            pass  # caching is an optimisation
        return data

    # --- lookup -------------------------------------------------------------------------------

    async def fetch(self, ind: Indicator) -> RawResponse:
        domain = self.query_value(ind)
        tld = domain.rsplit(".", 1)[-1].lower()
        base = (await self.services()).get(tld)
        if base is None:
            raise Unsupported(f"no RDAP service for .{tld}; age unknown")
        url = f"{base.rstrip('/')}/domain/{domain}"
        try:
            resp = await self.client.get(
                url, headers={"Accept": "application/rdap+json"}, follow_redirects=True
            )
        except httpx.TimeoutException as exc:
            raise Transient(f"timed out: {exc.__class__.__name__}") from exc
        except httpx.TransportError as exc:
            raise Transient(f"connection failed: {exc}") from exc
        raw = raise_for_status(resp)
        if not isinstance(raw.data, dict):
            raise BadInput("RDAP answer is not an object")
        return raw

    def not_found_result(self, ind: Indicator) -> SourceResult:
        result = super().not_found_result(ind)
        return result.model_copy(
            update={"summary": f"no RDAP record for {self.query_value(ind)} (may be unregistered)"}
        )

    def parse(self, ind: Indicator, raw: RawResponse) -> SourceResult:
        data: dict[str, Any] = raw.data if isinstance(raw.data, dict) else {}
        events = {
            str(e.get("eventAction")): _parse_date(e.get("eventDate"))
            for e in data.get("events") or []
            if isinstance(e, dict)
        }
        registered = events.get("registration")
        expires = events.get("expiration")
        registrar = _registrar(data)
        statuses = [str(s) for s in data.get("status") or [] if isinstance(s, str)]

        signals: list[Signal] = []

        def sig(name: str, value: Any) -> None:
            if value is not None and value != []:
                signals.append(Signal(source=self.name, name=name, value=value))

        parts: list[str] = []
        if registered:
            age = (_now() - registered).days
            sig("domain_age_days", age)
            sig("registered_at", registered.date().isoformat())
            parts.append(f"registered {registered.date().isoformat()} ({age} days ago)")
        else:
            parts.append("no registration date; age unknown")
        if expires:
            sig("expires_at", expires.date().isoformat())
        sig("registrar", registrar)
        sig("status", statuses)
        if registrar:
            parts.append(f"registrar {registrar}")

        return SourceResult(
            source=self.name,
            indicator=ind,
            status=SourceStatus.OK,
            signals=signals,
            summary="; ".join(parts),
            link=self.link(ind),
            raw=raw.data,
        )

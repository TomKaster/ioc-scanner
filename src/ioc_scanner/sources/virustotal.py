"""VirusTotal API v3: files (md5/sha1/sha256), IPs, domains and URLs. Needs ``VT_API_KEY``.

Free key: 4 requests/min and 500/day (reset 00:00 UTC). Errors come as
``{"error": {"code", "message"}}`` and are mapped by ``code``. Every lookup is added to
VirusTotal's dataset, and the public key is for non-commercial use only.
"""

from __future__ import annotations

import base64
import hashlib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import quote

import httpx

from ioc_scanner.models import Indicator, IndicatorType, Signal, SourceResult, SourceStatus
from ioc_scanner.sources.base import (
    AuthError,
    BadInput,
    NotFound,
    QuotaExhausted,
    RateLimit,
    RateLimited,
    RawResponse,
    Source,
    SourceOptions,
    Transient,
    TTLPolicy,
    parse_retry_after,
)

API = "https://www.virustotal.com/api/v3"
GUI = "https://www.virustotal.com/gui"

_HASHES = frozenset({IndicatorType.MD5, IndicatorType.SHA1, IndicatorType.SHA256})

# QuotaExceededError covers the minute, daily and monthly quotas alike. Our bucket keeps to the
# minute quota, so after this wait a second QuotaExceededError means the day (or month) is gone.
QUOTA_RETRY_AFTER = 61.0

# POST /files takes up to 32 MB; bigger files (up to 650 MB) go to a one-time URL from
# GET /files/upload_url. Checked against the v3 docs on 2026-12-04.
MAX_DIRECT_UPLOAD = 32 * 1024 * 1024
MAX_UPLOAD = 650 * 1024 * 1024
UPLOAD_TIMEOUT = httpx.Timeout(600.0, connect=10.0)


def url_id(url: str) -> str:
    """VT's URL identifier: unpadded URL-safe base64 of the URL."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def _now() -> datetime:
    return datetime.now(UTC)


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


class VirusTotal(Source):
    name: ClassVar[str] = "virustotal"
    display_name: ClassVar[str] = "VirusTotal"
    supports: ClassVar[frozenset[IndicatorType]] = frozenset(
        {*_HASHES, IndicatorType.IPV4, IndicatorType.IPV6, IndicatorType.DOMAIN, IndicatorType.URL}
    )
    key_setting: ClassVar[str | None] = "VT_API_KEY"
    rate: ClassVar[RateLimit] = RateLimit(per_minute=4, per_day=500, burst=1)
    ttl: ClassVar[TTLPolicy] = TTLPolicy()
    concurrency: ClassVar[int] = 1

    def __init__(
        self,
        client: httpx.AsyncClient,
        api_key: str | None = None,
        options: SourceOptions | None = None,
    ) -> None:
        super().__init__(client, api_key, options)
        self._quota_strikes = 0

    # --- requests -------------------------------------------------------------------------

    def endpoint(self, ind: Indicator) -> str:
        value = self.query_value(ind)
        if ind.type in _HASHES:
            return f"{API}/files/{value}"
        if ind.type in (IndicatorType.IPV4, IndicatorType.IPV6):
            return f"{API}/ip_addresses/{quote(value, safe='')}"
        if ind.type == IndicatorType.DOMAIN:
            return f"{API}/domains/{value}"
        if ind.type == IndicatorType.URL:
            return f"{API}/urls/{url_id(value)}"
        raise BadInput(f"VirusTotal can't look up {ind.type}")

    def link(self, ind: Indicator) -> str | None:
        value = self.query_value(ind)
        if ind.type in _HASHES:
            return f"{GUI}/file/{value}"
        if ind.type in (IndicatorType.IPV4, IndicatorType.IPV6):
            return f"{GUI}/ip-address/{quote(value, safe='')}"
        if ind.type == IndicatorType.DOMAIN:
            return f"{GUI}/domain/{value}"
        if ind.type == IndicatorType.URL:
            return f"{GUI}/url/{hashlib.sha256(value.encode()).hexdigest()}"
        return None

    def headers(self) -> dict[str, str]:
        return {"x-apikey": self.api_key or "", "Accept": "application/json"}

    async def fetch(self, ind: Indicator) -> RawResponse:
        try:
            resp = await self.client.get(self.endpoint(ind), headers=self.headers())
        except httpx.TimeoutException as exc:
            raise Transient(f"timed out: {exc.__class__.__name__}") from exc
        except httpx.TransportError as exc:
            raise Transient(f"connection failed: {exc}") from exc
        return self.check(resp)

    def check(self, resp: httpx.Response) -> RawResponse:
        """Map a VT response onto ``RawResponse`` or a typed error, by ``error.code``."""
        try:
            data: Any = resp.json()
        except ValueError:
            data = None
        status = resp.status_code
        if 200 <= status < 300:
            if not isinstance(data, dict):
                raise Transient(f"HTTP {status} with a body that is not JSON")
            self._quota_strikes = 0
            return RawResponse(status_code=status, data=data)

        error = data.get("error", {}) if isinstance(data, dict) else {}
        code = str(error.get("code") or "") if isinstance(error, dict) else ""
        message = str(error.get("message") or "") if isinstance(error, dict) else ""
        detail = f"{code}: {message}" if code and message else code or f"HTTP {status}"

        if code == "NotFoundError" or (status == 404 and not code):
            raise NotFound(RawResponse(status_code=status, data=data))
        if status == 401 or code in (
            "WrongCredentialsError",
            "AuthenticationRequiredError",
            "UserNotActiveError",
            "ForbiddenError",
        ):
            raise AuthError(detail)
        if code == "QuotaExceededError":
            self._quota_strikes += 1
            if self._quota_strikes >= 2:
                raise QuotaExhausted("VirusTotal quota used up (daily quota resets 00:00 UTC)")
            raise RateLimited(detail, QUOTA_RETRY_AFTER)
        if status == 429 or code == "TooManyRequestsError":
            raise RateLimited(detail, parse_retry_after(resp.headers.get("Retry-After")))
        if status == 403:
            raise AuthError(detail)
        if status >= 500 or code in ("TransientError", "DeadlineExceededError"):
            raise Transient(detail)
        raise BadInput(detail)

    # --- upload (opt-in, M7) ---------------------------------------------------------------

    async def upload(self, path: Path) -> str:
        """Submit a file for analysis and return VirusTotal's analysis id.

        Only the CLI's confirmed ``--upload`` flow calls this; lookups never upload anything.
        """
        size = path.stat().st_size
        if size > MAX_UPLOAD:
            raise BadInput(f"{path.name} is over VirusTotal's {MAX_UPLOAD >> 20} MB upload limit")
        url = f"{API}/files"
        try:
            if size > MAX_DIRECT_UPLOAD:
                resp = await self.client.get(f"{API}/files/upload_url", headers=self.headers())
                upload_url = self.check(resp).data.get("data")
                if not isinstance(upload_url, str) or not upload_url.startswith("https://"):
                    raise Transient("VirusTotal returned no usable upload URL")
                url = upload_url
            with path.open("rb") as fh:
                resp = await self.client.post(
                    url,
                    headers=self.headers(),
                    files={"file": (path.name, fh, "application/octet-stream")},
                    timeout=UPLOAD_TIMEOUT,
                )
        except httpx.TimeoutException as exc:
            raise Transient(f"upload timed out: {exc.__class__.__name__}") from exc
        except httpx.TransportError as exc:
            raise Transient(f"connection failed: {exc}") from exc
        data = self.check(resp).data.get("data")
        if not isinstance(data, dict) or data.get("type") != "analysis" or not data.get("id"):
            raise Transient("VirusTotal accepted the upload but returned no analysis id")
        return str(data["id"])

    # --- parsing ----------------------------------------------------------------------------

    def parse(self, ind: Indicator, raw: RawResponse) -> SourceResult:
        data = raw.data.get("data", {}) if isinstance(raw.data, dict) else {}
        attrs: dict[str, Any] = data.get("attributes") or {} if isinstance(data, dict) else {}
        stats = attrs.get("last_analysis_stats") or {}
        counts = {k: _int(stats.get(k)) or 0 for k in ("malicious", "suspicious", "harmless")}
        counts["undetected"] = _int(stats.get("undetected")) or 0
        engines = sum(counts.values())

        signals: list[Signal] = []

        def sig(name: str, value: Any) -> None:
            if value is not None:
                signals.append(Signal(source=self.name, name=name, value=value))

        sig("malicious_count", counts["malicious"])
        sig("suspicious_count", counts["suspicious"])
        sig("harmless_count", counts["harmless"])
        sig("undetected_count", counts["undetected"])
        sig("engine_count", engines)
        sig("reputation", _int(attrs.get("reputation")))
        tags = attrs.get("tags")
        if isinstance(tags, list) and tags:
            sig("tags", [str(t) for t in tags])

        extras: list[str] = []
        if ind.type in _HASHES:
            label = (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label")
            if isinstance(label, str) and label:
                sig("threat_label", label)
                extras.append(f"label {label}")
            name = attrs.get("meaningful_name")
            if isinstance(name, str) and name:
                sig("file_name", name)
                extras.append(name)
            ftype = attrs.get("type_description")
            if isinstance(ftype, str) and ftype:
                sig("file_type", ftype)
                extras.append(ftype)
            if isinstance(attrs.get("sha256"), str):
                sig("sha256", attrs["sha256"])
        elif ind.type == IndicatorType.DOMAIN:
            created = _int(attrs.get("creation_date"))
            if created:
                age = (_now() - datetime.fromtimestamp(created, UTC)).days
                sig("domain_age_days", age)
                extras.append(f"registered {age} days ago")
            registrar = attrs.get("registrar")
            if isinstance(registrar, str) and registrar:
                sig("registrar", registrar)
        elif ind.type in (IndicatorType.IPV4, IndicatorType.IPV6):
            owner = attrs.get("as_owner")
            if isinstance(owner, str) and owner:
                sig("as_owner", owner)
                extras.append(owner)
            sig("asn", _int(attrs.get("asn")))
            country = attrs.get("country")
            if isinstance(country, str) and country:
                sig("country", country)

        if engines:
            head = f"{counts['malicious']}/{engines} engines flag as malicious"
            if counts["suspicious"]:
                head += f", {counts['suspicious']} suspicious"
        else:
            head = "known to VirusTotal, no engine results yet"
        summary = "; ".join([head, *extras])

        link = self.link(ind)
        if isinstance(data, dict) and ind.type == IndicatorType.URL and data.get("id"):
            link = f"{GUI}/url/{data['id']}"
        return SourceResult(
            source=self.name,
            indicator=ind,
            status=SourceStatus.OK,
            signals=signals,
            summary=summary,
            link=link,
            raw=raw.data,
        )

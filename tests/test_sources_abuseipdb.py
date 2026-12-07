from __future__ import annotations

import httpx
import pytest
import respx

from helpers import fx, ind
from ioc_scanner.models import SourceStatus
from ioc_scanner.sources.abuseipdb import CHECK_URL, AbuseIPDB
from ioc_scanner.sources.base import (
    AuthError,
    BadInput,
    QuotaExhausted,
    RateLimited,
    RawResponse,
    Transient,
)

KEY = "abuseipdb-test-key"
P = AbuseIPDB.__new__(AbuseIPDB)


@pytest.fixture
async def src() -> AbuseIPDB:
    async with httpx.AsyncClient() as client:
        yield AbuseIPDB(client, KEY)  # type: ignore[misc]


def test_metadata() -> None:
    assert AbuseIPDB.key_setting == "ABUSEIPDB_API_KEY"
    assert AbuseIPDB.rate.per_day == 1000
    assert {t.value for t in AbuseIPDB.supports} == {"ipv4", "ipv6"}


def test_parse_reported() -> None:
    r = P.parse(
        ind("ipv4", "185.220.101.1"),
        RawResponse(status_code=200, data=fx("abuseipdb", "reported.json")),
    )
    assert r.status == SourceStatus.OK
    assert r.signal("confidence") == 100
    assert r.signal("total_reports") == 2451
    assert r.signal("is_tor") is True
    assert r.signal("is_whitelisted") is False
    assert r.signal("country") == "DE"
    assert r.summary == (
        "confidence 100%, 2451 report(s) from 412 user(s); Tor exit node; "
        "Data Center/Web Hosting/Transit"
    )
    assert r.link == "https://www.abuseipdb.com/check/185.220.101.1"


def test_parse_clean() -> None:
    r = P.parse(
        ind("ipv4", "8.8.8.8"), RawResponse(status_code=200, data=fx("abuseipdb", "clean.json"))
    )
    assert r.signal("confidence") == 0
    assert r.signal("is_whitelisted") is None  # null in the API: no signal
    assert r.summary.startswith("confidence 0%, no reports in 90 days")


@respx.mock
async def test_fetch_params_and_headers(src: AbuseIPDB) -> None:
    route = respx.get(CHECK_URL).respond(200, json=fx("abuseipdb", "clean.json"))
    await src.fetch(ind("ipv4", "8.8.8.8"))
    req = route.calls.last.request
    assert req.url.params["ipAddress"] == "8.8.8.8"
    assert req.url.params["maxAgeInDays"] == "90"
    assert req.headers["Key"] == KEY
    assert req.headers["Accept"] == "application/json"


@respx.mock
async def test_html_answer_is_transient(src: AbuseIPDB) -> None:
    respx.get(CHECK_URL).respond(200, text="<html>")
    with pytest.raises(Transient):
        await src.fetch(ind("ipv4", "8.8.8.8"))


@respx.mock
async def test_auth_error_keeps_detail(src: AbuseIPDB) -> None:
    respx.get(CHECK_URL).respond(401, json=fx("abuseipdb", "error_auth.json"))
    with pytest.raises(AuthError, match="Authentication failed"):
        await src.fetch(ind("ipv4", "8.8.8.8"))


@respx.mock
async def test_daily_limit_is_quota(src: AbuseIPDB) -> None:
    respx.get(CHECK_URL).respond(
        429,
        json=fx("abuseipdb", "error_limit.json"),
        headers={"Retry-After": "3600", "X-RateLimit-Remaining": "0"},
    )
    with pytest.raises(QuotaExhausted):
        await src.fetch(ind("ipv4", "8.8.8.8"))


@respx.mock
async def test_burst_limit_is_rate_limited(src: AbuseIPDB) -> None:
    respx.get(CHECK_URL).respond(
        429, json={"errors": [{"detail": "slow down", "status": 429}]}, headers={"Retry-After": "5"}
    )
    with pytest.raises(RateLimited) as info:
        await src.fetch(ind("ipv4", "8.8.8.8"))
    assert info.value.retry_after == 5


@respx.mock
async def test_unprocessable_is_bad_input(src: AbuseIPDB) -> None:
    respx.get(CHECK_URL).respond(
        422,
        json={"errors": [{"detail": "The ip address must be a valid IP address.", "status": 422}]},
    )
    with pytest.raises(BadInput, match="valid IP"):
        await src.fetch(ind("ipv4", "8.8.8.8"))

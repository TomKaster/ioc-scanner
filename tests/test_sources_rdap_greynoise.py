"""RDAP (recorded fixtures) and GreyNoise (one recorded, two hand-built)."""

from __future__ import annotations

import json
import os
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
import respx

from helpers import fx, ind
from ioc_scanner.engine.runner import Runner
from ioc_scanner.models import SourceStatus
from ioc_scanner.sources import rdap as rdap_module
from ioc_scanner.sources.base import AuthError, NotFound, QuotaExhausted, RawResponse, Transient
from ioc_scanner.sources.greynoise import API as GN_API
from ioc_scanner.sources.greynoise import GreyNoise
from ioc_scanner.sources.rdap import BOOTSTRAP_URL, RDAP, cache_dir

VERISIGN = "https://rdap.verisign.com/com/v1/domain"


@pytest.fixture
async def client() -> httpx.AsyncClient:
    async with httpx.AsyncClient() as c:
        yield c  # type: ignore[misc]


# --- RDAP ---------------------------------------------------------------------------------------


def test_rdap_queries_registrable_domain() -> None:
    src = RDAP.__new__(RDAP)
    assert src.query_value(ind("domain", "a.b.example.com")) == "example.com"
    assert src.query_value(ind("domain", "x.example.co.uk")) == "example.co.uk"


def test_rdap_parse_recorded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rdap_module, "_now", lambda: datetime(2026, 12, 4, tzinfo=UTC))
    src = RDAP.__new__(RDAP)
    r = src.parse(
        ind("domain", "www.example.com"),
        RawResponse(status_code=200, data=fx("rdap", "example.com.json")),
    )
    assert r.signal("registered_at") == "1995-08-14"
    assert (
        r.signal("domain_age_days")
        == (datetime(2026, 12, 4, tzinfo=UTC) - datetime(1995, 8, 14, 4, tzinfo=UTC)).days
    )
    assert r.signal("registrar") == "RESERVED-Internet Assigned Numbers Authority"
    assert r.signal("expires_at") == "2027-08-13"
    assert "client transfer prohibited" in r.signal("status")  # type: ignore[operator]
    assert r.summary.startswith("registered 1995-08-14 (")


def test_rdap_parse_without_registration_event() -> None:
    src = RDAP.__new__(RDAP)
    r = src.parse(ind("domain", "example.com"), RawResponse(status_code=200, data={"events": []}))
    assert r.signal("domain_age_days") is None
    assert r.summary.startswith("no registration date; age unknown")


@respx.mock
async def test_rdap_fetch_uses_bootstrap_and_caches_it(client: httpx.AsyncClient) -> None:
    boot = respx.get(BOOTSTRAP_URL).respond(200, json=fx("rdap", "dns_bootstrap.json"))
    dom = respx.get(f"{VERISIGN}/example.com").respond(200, json=fx("rdap", "example.com.json"))
    src = RDAP(client)
    raw = await src.fetch(ind("domain", "www.example.com"))
    assert raw.data["ldhName"] == "EXAMPLE.COM"
    assert dom.calls.last.request.headers["Accept"] == "application/rdap+json"
    assert (cache_dir() / "rdap-dns.json").exists()
    # A new instance (a new run) reads the bootstrap from disk.
    await RDAP(client).fetch(ind("domain", "example.com"))
    assert boot.call_count == 1


@respx.mock
async def test_rdap_stale_bootstrap_refetched(client: httpx.AsyncClient) -> None:
    path = cache_dir() / "rdap-dns.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"services": []}), encoding="utf-8")
    old = time.time() - 2 * 86400
    os.utime(path, (old, old))
    respx.get(BOOTSTRAP_URL).respond(200, json=fx("rdap", "dns_bootstrap.json"))
    respx.get(f"{VERISIGN}/example.com").respond(200, json=fx("rdap", "example.com.json"))
    await RDAP(client).fetch(ind("domain", "example.com"))
    assert "com" in json.loads(path.read_text(encoding="utf-8"))["services"][3][0]


@respx.mock
async def test_rdap_stale_bootstrap_used_when_iana_down(client: httpx.AsyncClient) -> None:
    path = cache_dir() / "rdap-dns.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(fx("rdap", "dns_bootstrap.json")), encoding="utf-8")
    old = time.time() - 2 * 86400
    os.utime(path, (old, old))
    respx.get(BOOTSTRAP_URL).respond(503)
    respx.get(f"{VERISIGN}/example.com").respond(200, json=fx("rdap", "example.com.json"))
    await RDAP(client).fetch(ind("domain", "example.com"))


@respx.mock
async def test_rdap_bootstrap_unavailable_is_transient(client: httpx.AsyncClient) -> None:
    respx.get(BOOTSTRAP_URL).respond(503)
    with pytest.raises(Transient):
        await RDAP(client).fetch(ind("domain", "example.com"))


@respx.mock
async def test_rdap_tld_without_service_is_unsupported(
    client: httpx.AsyncClient, cache: object
) -> None:
    respx.get(BOOTSTRAP_URL).respond(200, json=fx("rdap", "dns_bootstrap.json"))
    results = await Runner([RDAP(client)], None).collect([ind("domain", "example.de")])
    assert results[0].status == SourceStatus.UNSUPPORTED
    assert results[0].summary == "no RDAP service for .de; age unknown"
    assert results[0].error is None


@respx.mock
async def test_rdap_404_is_not_found(client: httpx.AsyncClient) -> None:
    respx.get(BOOTSTRAP_URL).respond(200, json=fx("rdap", "dns_bootstrap.json"))
    respx.get(f"{VERISIGN}/no-such-domain-x.com").respond(404)
    src = RDAP(client)
    with pytest.raises(NotFound):
        await src.fetch(ind("domain", "no-such-domain-x.com"))
    assert (
        "may be unregistered" in src.not_found_result(ind("domain", "no-such-domain-x.com")).summary
    )


@respx.mock
async def test_rdap_follows_redirects(client: httpx.AsyncClient) -> None:
    respx.get(BOOTSTRAP_URL).respond(200, json=fx("rdap", "dns_bootstrap.json"))
    respx.get(f"{VERISIGN}/example.com").respond(
        302, headers={"Location": "https://rdap.registrar.example/domain/example.com"}
    )
    respx.get("https://rdap.registrar.example/domain/example.com").respond(
        200, json=fx("rdap", "example.com.json")
    )
    raw = await RDAP(client).fetch(ind("domain", "example.com"))
    assert raw.data["ldhName"] == "EXAMPLE.COM"


def test_cache_dir_isolated_in_tests(hermetic_home: Path) -> None:
    assert cache_dir() == hermetic_home / "cache"


# --- GreyNoise ----------------------------------------------------------------------------------


def test_greynoise_enabled_without_key() -> None:
    src = GreyNoise.__new__(GreyNoise)
    src.api_key = None
    assert src.enabled()
    assert {t.value for t in GreyNoise.supports} == {"ipv4"}


def test_greynoise_parse_noise() -> None:
    r = GreyNoise.__new__(GreyNoise).parse(
        ind("ipv4", "45.155.205.233"),
        RawResponse(status_code=200, data=fx("greynoise", "noise_malicious.json")),
    )
    assert r.signal("noise") is True and r.signal("riot") is False
    assert r.signal("classification") == "malicious"
    assert r.signal("name") is None  # "unknown" is not a name
    assert r.summary == "internet scanner, classified malicious; last seen 2026-12-03"


def test_greynoise_parse_riot() -> None:
    r = GreyNoise.__new__(GreyNoise).parse(
        ind("ipv4", "1.1.1.1"),
        RawResponse(status_code=200, data=fx("greynoise", "riot_benign.json")),
    )
    assert r.signal("riot") is True
    assert r.summary == "known benign service: Cloudflare Public DNS"
    assert r.link == "https://viz.greynoise.io/riot/1.1.1.1"


@respx.mock
async def test_greynoise_keyless_request_and_not_observed(client: httpx.AsyncClient) -> None:
    route = respx.get(f"{GN_API}/45.33.32.157").respond(
        404, json=fx("greynoise", "not_observed.json")
    )
    results = await Runner([GreyNoise(client)], None).collect([ind("ipv4", "45.33.32.157")])
    assert "key" not in route.calls.last.request.headers
    r = results[0]
    assert r.status == SourceStatus.NOT_FOUND
    assert r.signal("noise") is False and r.signal("riot") is False
    assert r.summary.startswith("not observed scanning the internet")


@respx.mock
async def test_greynoise_sends_key_when_set(client: httpx.AsyncClient) -> None:
    route = respx.get(f"{GN_API}/1.1.1.1").respond(200, json=fx("greynoise", "riot_benign.json"))
    await GreyNoise(client, "gn-key").fetch(ind("ipv4", "1.1.1.1"))
    assert route.calls.last.request.headers["key"] == "gn-key"


@respx.mock
async def test_greynoise_429_is_quota_exhausted(client: httpx.AsyncClient) -> None:
    respx.get(url__startswith=GN_API).respond(429, json={"message": "rate limit"})
    with pytest.raises(QuotaExhausted, match="about 10 a day"):
        await GreyNoise(client).fetch(ind("ipv4", "1.1.1.1"))


@respx.mock
async def test_greynoise_quota_stops_the_run(client: httpx.AsyncClient) -> None:
    route = respx.get(url__startswith=GN_API).respond(429, json={"message": "rate limit"})
    ips = [ind("ipv4", f"203.0.113.{i}") for i in range(1, 4)]
    results = await Runner([GreyNoise(client)], None).collect(ips)
    assert [r.status for r in results] == [SourceStatus.QUOTA_EXHAUSTED] * 3
    assert route.call_count == 1


@respx.mock
async def test_greynoise_bad_key(client: httpx.AsyncClient) -> None:
    respx.get(url__startswith=GN_API).respond(401, json={"message": "invalid key"})
    with pytest.raises(AuthError, match="invalid key"):
        await GreyNoise(client, "bad").fetch(ind("ipv4", "1.1.1.1"))

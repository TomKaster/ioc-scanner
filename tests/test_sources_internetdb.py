"""InternetDB: parser tests from recorded fixtures (2026-12-04) and respx tests of ``fetch``."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import respx

from ioc_scanner.models import Indicator, IndicatorType, SourceStatus
from ioc_scanner.sources.base import (
    AuthError,
    BadInput,
    NotFound,
    RateLimited,
    RawResponse,
    Transient,
)
from ioc_scanner.sources.internetdb import InternetDB
from ioc_scanner.sources.registry import available_sources, build_sources

FIXTURES = Path(__file__).parent / "fixtures" / "internetdb"


def fixture(name: str) -> object:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def ip(value: str) -> Indicator:
    kind = IndicatorType.IPV6 if ":" in value else IndicatorType.IPV4
    return Indicator(type=kind, value=value, original=value)


# ``parse`` is pure and never touches the client, so parser tests need no HTTP client.
PARSER = InternetDB.__new__(InternetDB)


@pytest.fixture
async def source() -> InternetDB:
    async with httpx.AsyncClient() as client:
        yield InternetDB(client)  # type: ignore[misc]


# --- metadata -------------------------------------------------------------------------------


def test_metadata() -> None:
    assert InternetDB.name == "internetdb"
    assert InternetDB.key_setting is None
    assert InternetDB.supports == {IndicatorType.IPV4, IndicatorType.IPV6}
    assert InternetDB.ttl.hit.days == 7


async def test_enabled_without_key(source: InternetDB) -> None:
    assert source.enabled()
    assert source.supports_indicator(ip("8.8.8.8"))
    assert not source.supports_indicator(
        Indicator(type=IndicatorType.DOMAIN, value="example.com", original="example.com")
    )


def test_registry_lists_internetdb() -> None:
    assert InternetDB in available_sources(include_plugins=False)


async def test_build_sources() -> None:
    async with httpx.AsyncClient() as client:
        built = build_sources(client, {}, classes=[InternetDB])
    assert [s.name for s in built] == ["internetdb"]


# --- parse (no HTTP) -----------------------------------------------------------------------


def test_parse_hit() -> None:
    raw = RawResponse(status_code=200, data=fixture("8.8.8.8.json"))
    result = PARSER.parse(ip("8.8.8.8"), raw)
    assert result.status == SourceStatus.OK
    assert result.signal("ports") == [53, 443]
    assert result.signal("port_count") == 2
    assert result.signal("vuln_count") == 0
    assert result.signal("tags") == ["pqc"]
    assert "dns.google" in result.signal("hostnames")  # type: ignore[operator]
    assert result.summary.startswith("ports 53, 443")
    assert result.link == "https://www.shodan.io/host/8.8.8.8"
    assert result.raw == fixture("8.8.8.8.json")
    assert all(s.source == "internetdb" for s in result.signals)


def test_parse_cpes() -> None:
    raw = RawResponse(status_code=200, data=fixture("185.199.108.153.json"))
    result = PARSER.parse(ip("185.199.108.153"), raw)
    assert "cpe:/a:fastly:fastly" in result.signal("cpes")  # type: ignore[operator]


def test_parse_ipv6() -> None:
    value = "2001:4860:4860::8888"
    raw = RawResponse(status_code=200, data=fixture("2001_4860_4860__8888.json"))
    result = PARSER.parse(ip(value), raw)
    assert result.signal("ports") == [53, 443]
    assert result.link == "https://www.shodan.io/host/2001%3A4860%3A4860%3A%3A8888"


def test_parse_vulns_and_long_lists() -> None:
    # Hand-built: no recorded response had CVEs. Field shapes match the recorded ones.
    data = {
        "cpes": [],
        "hostnames": ["a.example", "b.example", "c.example"],
        "ip": "198.51.100.7",
        "ports": [8080, 22, 80, 443, 21, 25, 3389, 22],
        "tags": ["self-signed", "eol-os"],
        "vulns": ["CVE-2021-44228", "CVE-2014-0160", "CVE-2019-0708", "CVE-2017-0144"],
    }
    result = PARSER.parse(ip("8.8.4.4"), RawResponse(status_code=200, data=data))
    assert result.signal("ports") == [21, 22, 25, 80, 443, 3389, 8080]
    assert result.signal("vuln_count") == 4
    assert result.signal("vulns") == sorted(data["vulns"])
    assert "4 CVE(s): CVE-2014-0160, CVE-2017-0144, CVE-2019-0708 (+1 more)" in result.summary
    assert "(+1 more)" in result.summary.split("hostnames:")[1]
    assert "tags: self-signed, eol-os" in result.summary


def test_parse_tolerates_missing_or_odd_fields() -> None:
    raw = RawResponse(status_code=200, data={"ip": "8.8.8.8", "ports": "nope", "vulns": None})
    result = PARSER.parse(ip("8.8.8.8"), raw)
    assert result.status == SourceStatus.OK
    assert result.signal("ports") == []
    assert result.summary == "no open ports"


# --- fetch (respx) ---------------------------------------------------------------------------


@respx.mock
async def test_fetch_hit(source: InternetDB) -> None:
    route = respx.get("https://internetdb.shodan.io/8.8.8.8").respond(
        200, json=fixture("8.8.8.8.json")
    )
    raw = await source.fetch(ip("8.8.8.8"))
    assert route.called
    assert raw.status_code == 200
    assert raw.data["ports"] == [53, 443]


@respx.mock
async def test_fetch_ipv6_path_is_quoted(source: InternetDB) -> None:
    route = respx.get("https://internetdb.shodan.io/2001%3A4860%3A4860%3A%3A8888").respond(
        200, json=fixture("2001_4860_4860__8888.json")
    )
    await source.fetch(ip("2001:4860:4860::8888"))
    assert route.called


@respx.mock
async def test_fetch_404_is_not_found(source: InternetDB) -> None:
    respx.get("https://internetdb.shodan.io/45.33.32.157").respond(
        404, json=fixture("not_found.json")
    )
    with pytest.raises(NotFound) as info:
        await source.fetch(ip("45.33.32.157"))
    assert info.value.raw is not None
    assert info.value.raw.data == {"detail": "No information available"}


@respx.mock
@pytest.mark.parametrize(
    ("status", "error"),
    [(401, AuthError), (403, AuthError), (422, BadInput), (500, Transient), (503, Transient)],
)
async def test_fetch_error_mapping(source: InternetDB, status: int, error: type[Exception]) -> None:
    respx.get("https://internetdb.shodan.io/8.8.8.8").respond(status, json={"detail": "x"})
    with pytest.raises(error):
        await source.fetch(ip("8.8.8.8"))


@respx.mock
async def test_fetch_429_retry_after(source: InternetDB) -> None:
    respx.get("https://internetdb.shodan.io/8.8.8.8").respond(429, headers={"Retry-After": "7"})
    with pytest.raises(RateLimited) as info:
        await source.fetch(ip("8.8.8.8"))
    assert info.value.retry_after == 7


@respx.mock
async def test_fetch_timeout_is_transient(source: InternetDB) -> None:
    respx.get("https://internetdb.shodan.io/8.8.8.8").mock(side_effect=httpx.ConnectTimeout)
    with pytest.raises(Transient):
        await source.fetch(ip("8.8.8.8"))


@respx.mock
async def test_fetch_connect_error_is_transient(source: InternetDB) -> None:
    respx.get("https://internetdb.shodan.io/8.8.8.8").mock(side_effect=httpx.ConnectError)
    with pytest.raises(Transient):
        await source.fetch(ip("8.8.8.8"))


@respx.mock
async def test_fetch_html_200_is_transient(source: InternetDB) -> None:
    respx.get("https://internetdb.shodan.io/8.8.8.8").respond(200, text="<html>")
    with pytest.raises(Transient):
        await source.fetch(ip("8.8.8.8"))

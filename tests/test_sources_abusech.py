"""URLhaus and MalwareBazaar (abuse.ch)."""

from __future__ import annotations

import httpx
import pytest
import respx

from helpers import fx, ind
from ioc_scanner.models import SourceStatus
from ioc_scanner.sources.base import AuthError, BadInput, NotFound, RawResponse, SourceOptions
from ioc_scanner.sources.malwarebazaar import MALWAREBAZAAR_API, MalwareBazaar
from ioc_scanner.sources.urlhaus import URLHAUS_API, URLhaus

KEY = "abusech-test-key"
MD5 = "44d88612fea8a8f36de82e1278abb02f"
SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

UH = URLhaus.__new__(URLhaus)
UH.options = SourceOptions()
MB = MalwareBazaar.__new__(MalwareBazaar)


@pytest.fixture
async def client() -> httpx.AsyncClient:
    async with httpx.AsyncClient() as c:
        yield c  # type: ignore[misc]


def form(request: httpx.Request) -> dict[str, str]:
    from urllib.parse import parse_qsl

    return dict(parse_qsl(request.content.decode()))


# --- URLhaus ------------------------------------------------------------------------------------


def test_urlhaus_metadata() -> None:
    assert URLhaus.key_setting == MalwareBazaar.key_setting == "ABUSECH_AUTH_KEY"
    assert {t.value for t in URLhaus.supports} == {"url", "domain", "ipv4", "md5", "sha256"}


def test_urlhaus_parse_url() -> None:
    r = UH.parse(
        ind("url", "http://evil.example.com/a"),
        RawResponse(status_code=200, data=fx("urlhaus", "url_ok.json")),
    )
    assert r.signal("listed") is True
    assert r.signal("url_status") == "online"
    assert r.signal("threat") == "malware_download"
    assert r.signal("tags") == ["emotet", "doc"]
    assert r.signal("blacklists") == ["spamhaus_dbl"]
    assert r.signal("payload_count") == 1
    assert r.summary == "listed: malware_download, online; tags: emotet, doc; on spamhaus_dbl"
    assert r.link == "https://urlhaus.abuse.ch/url/233833/"


def test_urlhaus_parse_host() -> None:
    r = UH.parse(
        ind("domain", "evil.example.com"),
        RawResponse(status_code=200, data=fx("urlhaus", "host_ok.json")),
    )
    assert r.signal("url_count") == 3
    assert r.signal("online_count") == 1
    assert r.signal("tags") == ["emotet", "exe"]
    assert r.signal("first_seen") == "2026-11-20 07:09:01 UTC"
    assert r.summary.startswith("host listed with 3 malicious URL(s), 1 online")


def test_urlhaus_parse_payload() -> None:
    r = UH.parse(
        ind("sha256", SHA256), RawResponse(status_code=200, data=fx("urlhaus", "payload_ok.json"))
    )
    assert r.signal("signature") == "Emotet"
    assert r.signal("url_count") == 7
    assert r.summary == "payload listed: Emotet; served from 7 URL(s)"


@respx.mock
@pytest.mark.parametrize(
    ("kind", "value", "path", "field", "sent"),
    [
        ("url", "http://evil.example.com/a?token=x#f", "url/", "url", "http://evil.example.com/a"),
        ("domain", "evil.example.com", "host/", "host", "evil.example.com"),
        ("ipv4", "203.0.113.9", "host/", "host", "203.0.113.9"),
        ("md5", MD5, "payload/", "md5_hash", MD5),
        ("sha256", SHA256, "payload/", "sha256_hash", SHA256),
    ],
)
async def test_urlhaus_requests(
    client: httpx.AsyncClient, kind: str, value: str, path: str, field: str, sent: str
) -> None:
    route = respx.post(f"{URLHAUS_API}/{path}").respond(200, json=fx("urlhaus", "url_ok.json"))
    await URLhaus(client, KEY).fetch(ind(kind, value))
    req = route.calls.last.request
    assert form(req) == {field: sent}
    assert req.headers["Auth-Key"] == KEY


@respx.mock
async def test_urlhaus_full_urls_option(client: httpx.AsyncClient) -> None:
    route = respx.post(f"{URLHAUS_API}/url/").respond(200, json=fx("urlhaus", "url_ok.json"))
    src = URLhaus(client, KEY, SourceOptions(full_urls=True))
    await src.fetch(ind("url", "http://evil.example.com/a?token=x"))
    assert form(route.calls.last.request) == {"url": "http://evil.example.com/a?token=x"}


@respx.mock
async def test_urlhaus_no_results(client: httpx.AsyncClient) -> None:
    respx.post(f"{URLHAUS_API}/host/").respond(200, json=fx("urlhaus", "no_results.json"))
    with pytest.raises(NotFound):
        await URLhaus(client, KEY).fetch(ind("domain", "example.org"))


@respx.mock
async def test_urlhaus_invalid(client: httpx.AsyncClient) -> None:
    respx.post(f"{URLHAUS_API}/url/").respond(200, json=fx("urlhaus", "invalid_url.json"))
    with pytest.raises(BadInput, match="invalid_url"):
        await URLhaus(client, KEY).fetch(ind("url", "http://x.example/"))


@respx.mock
async def test_urlhaus_typo_status_accepted(client: httpx.AsyncClient) -> None:
    respx.post(f"{URLHAUS_API}/host/").respond(200, json={"query_staus": "no_results"})
    with pytest.raises(NotFound):
        await URLhaus(client, KEY).fetch(ind("domain", "example.org"))


@respx.mock
async def test_urlhaus_bad_key(client: httpx.AsyncClient) -> None:
    respx.post(f"{URLHAUS_API}/host/").respond(401, json={"query_status": "unknown_auth_key"})
    with pytest.raises(AuthError):
        await URLhaus(client, KEY).fetch(ind("domain", "example.org"))


# --- MalwareBazaar --------------------------------------------------------------------------------


def test_malwarebazaar_parse() -> None:
    r = MB.parse(
        ind("md5", MD5), RawResponse(status_code=200, data=fx("malwarebazaar", "sample.json"))
    )
    assert r.status == SourceStatus.OK
    assert r.signal("listed") is True
    assert r.signal("signature") == "AgentTesla"
    assert r.signal("delivery_method") == "email_attachment"
    assert r.signal("sha256") == SHA256
    assert r.summary.startswith("known sample: AgentTesla; exe; tags: AgentTesla, exe")
    assert r.link == f"https://bazaar.abuse.ch/sample/{SHA256}/"


@respx.mock
@pytest.mark.parametrize("kind", ["md5", "sha1", "sha256"])
async def test_malwarebazaar_request(client: httpx.AsyncClient, kind: str) -> None:
    value = {"md5": MD5, "sha1": "3395856ce81f2b7382dee72602f798b642f14140", "sha256": SHA256}[kind]
    route = respx.post(MALWAREBAZAAR_API).respond(200, json=fx("malwarebazaar", "sample.json"))
    await MalwareBazaar(client, KEY).fetch(ind(kind, value))
    assert form(route.calls.last.request) == {"query": "get_info", "hash": value}
    assert route.calls.last.request.headers["Auth-Key"] == KEY


@respx.mock
async def test_malwarebazaar_not_found(client: httpx.AsyncClient) -> None:
    respx.post(MALWAREBAZAAR_API).respond(200, json=fx("malwarebazaar", "hash_not_found.json"))
    with pytest.raises(NotFound):
        await MalwareBazaar(client, KEY).fetch(ind("md5", MD5))


@respx.mock
async def test_malwarebazaar_illegal_hash(client: httpx.AsyncClient) -> None:
    respx.post(MALWAREBAZAAR_API).respond(200, json=fx("malwarebazaar", "illegal_hash.json"))
    with pytest.raises(BadInput, match="illegal_hash"):
        await MalwareBazaar(client, KEY).fetch(ind("md5", MD5))


@respx.mock
async def test_malwarebazaar_unexpected_status(client: httpx.AsyncClient) -> None:
    from ioc_scanner.sources.base import Transient

    respx.post(MALWAREBAZAAR_API).respond(200, json={"query_status": "something_new"})
    with pytest.raises(Transient):
        await MalwareBazaar(client, KEY).fetch(ind("md5", MD5))

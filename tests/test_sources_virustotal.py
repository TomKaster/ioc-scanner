"""VirusTotal: parser tests from hand-built fixtures (see fixtures/virustotal/README.md) and
respx tests of ``fetch`` and the ``error.code`` mapping."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from ioc_scanner.engine.ratelimit import UnlimitedBucket
from ioc_scanner.engine.runner import Runner
from ioc_scanner.models import Indicator, IndicatorType, SourceStatus
from ioc_scanner.sources import virustotal as vt_module
from ioc_scanner.sources.base import (
    AuthError,
    BadInput,
    NotFound,
    QuotaExhausted,
    RateLimited,
    RawResponse,
    SourceOptions,
    Transient,
)
from ioc_scanner.sources.virustotal import API, VirusTotal, url_id

FIXTURES = Path(__file__).parent / "fixtures" / "virustotal"
KEY = "test-key-not-real"


def fx(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def ind(kind: IndicatorType, value: str) -> Indicator:
    return Indicator(type=kind, value=value, original=value)


MD5 = ind(IndicatorType.MD5, "44d88612fea8a8f36de82e1278abb02f")
IP = ind(IndicatorType.IPV4, "8.8.8.8")
DOMAIN = ind(IndicatorType.DOMAIN, "evil-login.example")
URL = ind(IndicatorType.URL, "http://evil.example.com/a?token=secret#frag")

PARSER = VirusTotal.__new__(VirusTotal)
PARSER.options = SourceOptions()


@pytest.fixture
async def vt() -> VirusTotal:
    async with httpx.AsyncClient() as client:
        yield VirusTotal(client, KEY)  # type: ignore[misc]


# --- metadata and helpers ---------------------------------------------------------------------


def test_metadata() -> None:
    assert VirusTotal.key_setting == "VT_API_KEY"
    assert VirusTotal.rate.per_minute == 4 and VirusTotal.rate.per_day == 500
    assert IndicatorType.EMAIL not in VirusTotal.supports
    assert {IndicatorType.MD5, IndicatorType.URL, IndicatorType.IPV6} <= VirusTotal.supports


async def test_disabled_without_key() -> None:
    async with httpx.AsyncClient() as client:
        assert not VirusTotal(client, None).enabled()
        assert not VirusTotal(client, "").enabled()
        assert VirusTotal(client, KEY).enabled()


def test_url_id_is_unpadded_urlsafe_base64() -> None:
    url = "http://www.example.com/a?b"
    assert url_id(url) == base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    assert "=" not in url_id("http://a.example/")


def test_url_stripped_by_default() -> None:
    assert PARSER.query_value(URL) == "http://evil.example.com/a"
    assert PARSER.endpoint(URL) == f"{API}/urls/{url_id('http://evil.example.com/a')}"
    full = VirusTotal.__new__(VirusTotal)
    full.options = SourceOptions(full_urls=True)
    assert full.query_value(URL) == URL.value


def test_endpoints() -> None:
    assert PARSER.endpoint(MD5) == f"{API}/files/{MD5.value}"
    assert PARSER.endpoint(IP) == f"{API}/ip_addresses/8.8.8.8"
    assert PARSER.endpoint(DOMAIN) == f"{API}/domains/evil-login.example"
    v6 = ind(IndicatorType.IPV6, "2001:db8::1")
    assert PARSER.endpoint(v6) == f"{API}/ip_addresses/2001%3Adb8%3A%3A1"


def test_links() -> None:
    assert PARSER.link(MD5) == f"https://www.virustotal.com/gui/file/{MD5.value}"
    assert PARSER.link(IP) == "https://www.virustotal.com/gui/ip-address/8.8.8.8"
    assert PARSER.link(DOMAIN) == "https://www.virustotal.com/gui/domain/evil-login.example"


# --- parse --------------------------------------------------------------------------------------


def test_parse_file() -> None:
    result = PARSER.parse(MD5, RawResponse(status_code=200, data=fx("file_eicar.json")))
    assert result.status == SourceStatus.OK
    assert result.signal("malicious_count") == 66
    assert result.signal("engine_count") == 71
    assert result.signal("threat_label") == "virus.eicar/test"
    assert result.signal("file_name") == "eicar.com"
    assert result.signal("sha256") == fx("file_eicar.json")["data"]["id"]
    assert result.summary.startswith("66/71 engines flag as malicious; label virus.eicar/test")


def test_parse_ip() -> None:
    result = PARSER.parse(IP, RawResponse(status_code=200, data=fx("ip_8.8.8.8.json")))
    assert result.signal("malicious_count") == 0
    assert result.signal("engine_count") == 93
    assert result.signal("as_owner") == "GOOGLE"
    assert result.signal("asn") == 15169
    assert result.summary == "0/93 engines flag as malicious; GOOGLE"


def test_parse_domain_age(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vt_module, "_now", lambda: datetime(2026, 12, 4, tzinfo=UTC))
    result = PARSER.parse(DOMAIN, RawResponse(status_code=200, data=fx("domain_young.json")))
    assert result.signal("domain_age_days") == 9  # created 2026-11-25 per the fixture
    assert result.signal("suspicious_count") == 2
    assert "7/92 engines flag as malicious, 2 suspicious" in result.summary
    assert "registered 9 days ago" in result.summary


def test_parse_url_without_results() -> None:
    result = PARSER.parse(URL, RawResponse(status_code=200, data=fx("url_queued.json")))
    assert result.signal("engine_count") == 0
    assert result.summary == "known to VirusTotal, no engine results yet"
    assert (
        result.link == f"https://www.virustotal.com/gui/url/{fx('url_queued.json')['data']['id']}"
    )


def test_parse_tolerates_odd_bodies() -> None:
    for data in ({}, {"data": None}, {"data": {"attributes": None}}, []):
        result = PARSER.parse(IP, RawResponse(status_code=200, data=data))
        assert result.status == SourceStatus.OK
        assert result.signal("engine_count") == 0


# --- fetch and error mapping -------------------------------------------------------------------


@respx.mock
async def test_fetch_sends_key_header(vt: VirusTotal) -> None:
    route = respx.get(f"{API}/files/{MD5.value}").respond(200, json=fx("file_eicar.json"))
    raw = await vt.fetch(MD5)
    assert raw.data["data"]["type"] == "file"
    assert route.calls.last.request.headers["x-apikey"] == KEY


@respx.mock
async def test_fetch_url_uses_stripped_id(vt: VirusTotal) -> None:
    route = respx.get(f"{API}/urls/{url_id('http://evil.example.com/a')}").respond(
        200, json=fx("url_queued.json")
    )
    await vt.fetch(URL)
    assert route.called
    assert "secret" not in str(route.calls.last.request.url)


@respx.mock
@pytest.mark.parametrize(
    ("status", "body", "error"),
    [
        (404, "error_not_found.json", NotFound),
        (401, "error_wrong_key.json", AuthError),
        (403, {"error": {"code": "ForbiddenError", "message": "no"}}, AuthError),
        (401, {"error": {"code": "UserNotActiveError", "message": "x"}}, AuthError),
        (429, "error_too_many.json", RateLimited),
        (503, {"error": {"code": "TransientError", "message": "x"}}, Transient),
        (504, {"error": {"code": "DeadlineExceededError", "message": "x"}}, Transient),
        (400, {"error": {"code": "InvalidArgumentError", "message": "bad"}}, BadInput),
        (502, None, Transient),
    ],
)
async def test_error_mapping(vt: VirusTotal, status: int, body: Any, error: type) -> None:
    payload = fx(body) if isinstance(body, str) else body
    kwargs = {"json": payload} if payload is not None else {"text": "<html>bad gateway"}
    respx.get(f"{API}/files/{MD5.value}").respond(status, **kwargs)
    with pytest.raises(error):
        await vt.fetch(MD5)


@respx.mock
async def test_error_message_kept(vt: VirusTotal) -> None:
    respx.get(f"{API}/files/{MD5.value}").respond(401, json=fx("error_wrong_key.json"))
    with pytest.raises(AuthError, match="WrongCredentialsError: Wrong API key"):
        await vt.fetch(MD5)


@respx.mock
async def test_too_many_requests_uses_retry_after(vt: VirusTotal) -> None:
    respx.get(f"{API}/files/{MD5.value}").respond(
        429, json=fx("error_too_many.json"), headers={"Retry-After": "20"}
    )
    with pytest.raises(RateLimited) as info:
        await vt.fetch(MD5)
    assert info.value.retry_after == 20


@respx.mock
async def test_quota_exceeded_waits_once_then_gives_up(vt: VirusTotal) -> None:
    respx.get(f"{API}/files/{MD5.value}").respond(429, json=fx("error_quota.json"))
    with pytest.raises(RateLimited) as info:
        await vt.fetch(MD5)
    assert info.value.retry_after == vt_module.QUOTA_RETRY_AFTER
    with pytest.raises(QuotaExhausted):
        await vt.fetch(MD5)


@respx.mock
async def test_quota_strike_reset_by_success(vt: VirusTotal) -> None:
    route = respx.get(f"{API}/files/{MD5.value}")
    route.side_effect = [
        httpx.Response(429, json=fx("error_quota.json")),
        httpx.Response(200, json=fx("file_eicar.json")),
        httpx.Response(429, json=fx("error_quota.json")),
    ]
    with pytest.raises(RateLimited):
        await vt.fetch(MD5)
    await vt.fetch(MD5)
    with pytest.raises(RateLimited):  # a fresh strike, not exhaustion
        await vt.fetch(MD5)


@respx.mock
async def test_timeout_is_transient(vt: VirusTotal) -> None:
    respx.get(f"{API}/files/{MD5.value}").mock(side_effect=httpx.ReadTimeout)
    with pytest.raises(Transient):
        await vt.fetch(MD5)


# --- through the runner ---------------------------------------------------------------------------


class NoSleep:
    def __init__(self) -> None:
        self.slept: list[float] = []

    async def __call__(self, seconds: float) -> None:
        self.slept.append(seconds)


@respx.mock
async def test_runner_quota_exhaustion_stops_vt(cache: Any) -> None:
    route = respx.get(url__startswith=f"{API}/files/").respond(429, json=fx("error_quota.json"))
    hashes = [ind(IndicatorType.MD5, f"{i:032x}") for i in range(1, 4)]
    async with httpx.AsyncClient() as client:
        src = VirusTotal(client, KEY)
        runner = Runner([src], cache, sleep=NoSleep(), buckets={"virustotal": UnlimitedBucket()})
        results = await runner.collect(hashes)
    assert [r.status for r in results] == [SourceStatus.QUOTA_EXHAUSTED] * 3
    assert route.call_count == 2  # one wait-and-retry, then the source stops
    assert await cache.quota_used("virustotal") == 500


@respx.mock
async def test_runner_marks_stripped_url(cache: Any) -> None:
    respx.get(f"{API}/urls/{url_id('http://evil.example.com/a')}").respond(
        200, json=fx("url_queued.json")
    )
    async with httpx.AsyncClient() as client:
        src = VirusTotal(client, KEY)
        runner = Runner([src], cache, buckets={"virustotal": UnlimitedBucket()})
        first = await runner.collect([URL])
        again = await runner.collect([URL])
    assert first[0].queried_as == "http://evil.example.com/a"
    assert again[0].from_cache and again[0].queried_as == "http://evil.example.com/a"


# --- upload (M7) ------------------------------------------------------------------------------


@pytest.fixture
def sample(tmp_path: Path) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(b"MZ not really a program")
    return path


async def test_upload_small_file_posts_to_files(sample: Path) -> None:
    async with httpx.AsyncClient() as client, respx.mock() as router:
        route = router.post(f"{API}/files").respond(200, json=fx("analysis_queued.json"))
        analysis = await VirusTotal(client, KEY).upload(sample)
    assert analysis == fx("analysis_queued.json")["data"]["id"]
    request = route.calls.last.request
    assert request.headers["x-apikey"] == KEY
    body = request.content
    assert b'name="file"; filename="sample.bin"' in body
    assert b"MZ not really a program" in body


async def test_upload_large_file_uses_upload_url(
    sample: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(vt_module, "MAX_DIRECT_UPLOAD", 4)
    target = fx("upload_url.json")["data"]
    async with httpx.AsyncClient() as client, respx.mock(assert_all_called=False) as router:
        get_url = router.get(f"{API}/files/upload_url").respond(200, json=fx("upload_url.json"))
        post = router.post(target).respond(200, json=fx("analysis_queued.json"))
        direct = router.post(f"{API}/files")
        await VirusTotal(client, KEY).upload(sample)
    assert get_url.called and post.called and not direct.called
    assert post.calls.last.request.headers["x-apikey"] == KEY


async def test_upload_rejects_oversized_file(sample: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vt_module, "MAX_UPLOAD", 4)
    async with httpx.AsyncClient() as client, respx.mock() as router:
        with pytest.raises(BadInput, match="upload limit"):
            await VirusTotal(client, KEY).upload(sample)
        assert not router.calls


async def test_upload_bad_upload_url(sample: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vt_module, "MAX_DIRECT_UPLOAD", 4)
    async with httpx.AsyncClient() as client, respx.mock() as router:
        router.get(f"{API}/files/upload_url").respond(200, json={"data": "http://plain.example/"})
        with pytest.raises(Transient, match="upload URL"):
            await VirusTotal(client, KEY).upload(sample)


@pytest.mark.parametrize(
    ("status", "body", "error"),
    [
        (401, "error_wrong_key.json", AuthError),
        (429, "error_too_many.json", RateLimited),
        (200, None, Transient),
    ],
)
async def test_upload_errors(sample: Path, status: int, body: str | None, error: type) -> None:
    payload = fx(body) if body else {"data": {"type": "file", "id": "x"}}
    async with httpx.AsyncClient() as client, respx.mock() as router:
        router.post(f"{API}/files").respond(status, json=payload)
        with pytest.raises(error):
            await VirusTotal(client, KEY).upload(sample)

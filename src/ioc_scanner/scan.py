"""Pieces of a scan shared by the CLI and the GUI: the HTTP client, building a ``Run`` from
results, and the file indicator for a locally hashed file."""

from __future__ import annotations

import asyncio
import ssl
import uuid
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime

import httpx
import truststore

from ioc_scanner import __version__
from ioc_scanner.engine.cache import Cache
from ioc_scanner.hashing import FileHashes
from ioc_scanner.models import Indicator, IndicatorType, Run, SourceResult
from ioc_scanner.sources.base import QuotaExhausted, RateLimited
from ioc_scanner.sources.virustotal import QUOTA_RETRY_AFTER, VirusTotal
from ioc_scanner.verdict import RuleSet, score_all


def ssl_context() -> ssl.SSLContext:
    """Verify HTTPS certificates against the operating system's trust store (Windows certificate
    store, macOS Keychain, the system CA bundle on Linux) rather than a bundled CA list, so a
    company CA that inspects HTTPS traffic is trusted wherever the OS trusts it."""
    return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)


def http_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        verify=ssl_context(),
        timeout=httpx.Timeout(20.0, connect=10.0),
        headers={"User-Agent": f"ioc-scanner/{__version__}"},
        follow_redirects=False,
    )


def make_run(
    indicators: list[Indicator],
    results: list[SourceResult],
    rules: RuleSet,
    names: Mapping[str, str],
) -> Run:
    return Run(
        id=uuid.uuid4().hex,
        created_at=datetime.now(UTC),
        indicators=indicators,
        results=results,
        verdicts=score_all(indicators, results, rules, dict(names)),
    )


def file_indicator(fh: FileHashes) -> Indicator:
    """A hashed local file is looked up by its SHA-256; ``original`` is the file name."""
    return Indicator(type=IndicatorType.SHA256, value=fh.sha256, original=fh.path.name)


def merge_file_indicators(indicators: list[Indicator], files: list[FileHashes]) -> list[Indicator]:
    """Add each file's SHA-256 indicator unless the text (or another file) already has it."""
    out = list(indicators)
    known = {i.key for i in out}
    for fh in files:
        hashed = file_indicator(fh)
        if hashed.key not in known:
            known.add(hashed.key)
            out.append(hashed)
    return out


def history_input(text: str, files: list[FileHashes]) -> str:
    """What history stores as a run's input: the text, plus one line per hashed file (a file's
    contents are never stored)."""
    lines = [f"[file] {fh.path.name} sha256={fh.sha256}" for fh in files]
    return "\n".join([text, *lines]) if text and lines else text or "\n".join(lines)


UPLOAD_WORD = "upload"


async def upload_file(
    fh: FileHashes,
    api_key: str,
    cache: Cache | None,
    *,
    on_wait: Callable[[float], None] | None = None,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> str:
    """Upload one file to VirusTotal and return the analysis id (decision 4: callers must have
    had the user type ``upload`` for this file, after a "not found" lookup).

    Counts against the daily quota; one rate-limit answer waits and retries once. Afterwards the
    cached "not found" is dropped so the next scan asks VirusTotal again."""
    async with http_client() as client:
        vt = VirusTotal(client, api_key)
        for attempt in range(2):
            limit = vt.rate.per_day
            if cache is not None and limit and not await cache.try_consume_quota(vt.name, limit):
                raise QuotaExhausted(f"daily quota of {limit} used up (resets 00:00 UTC)")
            try:
                analysis = await vt.upload(fh.path)
            except RateLimited as exc:
                if attempt:
                    raise
                wait = exc.retry_after or QUOTA_RETRY_AFTER
                if on_wait is not None:
                    on_wait(wait)
                await sleep(wait)
                continue
            if cache is not None:
                await cache.forget(vt.name, IndicatorType.SHA256, fh.sha256)
            return analysis
    raise AssertionError("unreachable")

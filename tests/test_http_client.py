"""The shared HTTP client verifies certificates against the OS trust store (truststore), so a
company CA that inspects HTTPS is accepted wherever the OS accepts it."""

from __future__ import annotations

import ssl
from typing import Any

import httpx
import pytest
import truststore

from ioc_scanner import scan


def test_ssl_context_uses_the_os_trust_store() -> None:
    ctx = scan.ssl_context()
    assert isinstance(ctx, truststore.SSLContext)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname


async def test_http_client_passes_the_context(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}
    real = httpx.AsyncClient

    def spy(**kwargs: Any) -> httpx.AsyncClient:
        seen.update(kwargs)
        return real(**kwargs)

    monkeypatch.setattr(scan.httpx, "AsyncClient", spy)
    async with scan.http_client():
        pass
    assert isinstance(seen["verify"], truststore.SSLContext)
    assert seen["follow_redirects"] is False

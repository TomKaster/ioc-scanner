from __future__ import annotations

import socket
from datetime import UTC, datetime
from typing import Any

import pytest

from conftest import NetworkAccessError
from ioc_scanner.sources import registry
from ioc_scanner.sources.base import Source, parse_retry_after
from ioc_scanner.sources.internetdb import InternetDB


def test_network_still_blocked() -> None:
    with pytest.raises(NetworkAccessError):
        socket.create_connection(("internetdb.shodan.io", 443))
    with socket.socket() as sock, pytest.raises(NetworkAccessError):
        sock.connect(("93.184.215.14", 443))


def test_retry_after_seconds() -> None:
    assert parse_retry_after("12") == 12
    assert parse_retry_after(" 1.5 ") == 1.5
    assert parse_retry_after("-3") == 0
    assert parse_retry_after(None) is None
    assert parse_retry_after("") is None
    assert parse_retry_after("soon") is None


def test_retry_after_http_date() -> None:
    now = datetime(2026, 12, 4, 12, 0, 0, tzinfo=UTC)
    assert parse_retry_after("Fri, 04 Dec 2026 12:00:30 GMT", now=now) == 30
    assert parse_retry_after("Fri, 04 Dec 2026 11:00:00 GMT", now=now) == 0


class _EP:
    def __init__(self, name: str, obj: Any = None, error: Exception | None = None) -> None:
        self.name = name
        self._obj = obj
        self._error = error

    def load(self) -> Any:
        if self._error:
            raise self._error
        return self._obj


class Plugin(InternetDB):
    name = "plugin_source"


class Clash(InternetDB):
    name = "internetdb"


def test_plugins_loaded_and_bad_ones_skipped(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    eps = [
        _EP("good", Plugin),
        _EP("broken", error=ImportError("boom")),
        _EP("notasource", object),
        _EP("clash", Clash),
    ]
    monkeypatch.setattr(registry, "entry_points", lambda group: eps)
    classes = registry.available_sources()
    assert classes == [*registry.BUILTIN_SOURCES, Plugin]
    assert all(issubclass(c, Source) for c in classes)
    text = caplog.text
    assert "broken" in text and "notasource" in text and "already in use" in text


def test_no_plugins(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(registry, "entry_points", lambda group: [])
    assert registry.available_sources() == list(registry.BUILTIN_SOURCES)

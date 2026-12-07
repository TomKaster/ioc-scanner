"""Test-wide guards. No test may touch the network (handoff ground rule): any attempt to open
a socket connection fails the test. HTTP sources are tested with respx, which never opens one.

The one exception is a literal loopback address: on Windows, asyncio's event loop builds its
self-pipe with ``socket.socketpair()``, which connects to 127.0.0.1. DNS stays blocked, so a
loopback exception can't be used to reach anything else.

Settings are hermetic too: every test runs in an empty temp directory (no .env), with a config
file path that doesn't exist, a temp database and cache folder, no API keys from the
environment, and an in-memory keyring, so real keys and data on the developer's machine can
never reach a test (and tests never write to the real data or cache folders).
"""

from __future__ import annotations

import ipaddress
import os
import socket
from pathlib import Path
from typing import Any

import pytest

from ioc_scanner import config

# GUI tests never open a window on screen (and CI has no display).
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


class NetworkAccessError(RuntimeError):
    pass


def _blocked(*_args: object, **_kwargs: object) -> None:
    raise NetworkAccessError("Network access is blocked in tests (use respx).")


def _is_loopback(address: Any) -> bool:
    if not isinstance(address, tuple) or not address or not isinstance(address[0], str):
        return False
    try:
        return ipaddress.ip_address(address[0]).is_loopback
    except ValueError:
        return False


_real_connect = socket.socket.connect
_real_connect_ex = socket.socket.connect_ex


def _guarded_connect(self: socket.socket, address: Any) -> None:
    if not _is_loopback(address):
        _blocked()
    _real_connect(self, address)


def _guarded_connect_ex(self: socket.socket, address: Any) -> int:
    if not _is_loopback(address):
        _blocked()
    return _real_connect_ex(self, address)


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket.socket, "connect", _guarded_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", _guarded_connect_ex)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)


class FakeKeyring:
    """In-memory stand-in for the ``keyring`` module."""

    class errors:
        class PasswordDeleteError(Exception):
            pass

    def __init__(self) -> None:
        self.store: dict[tuple[str, str], str] = {}

    def get_password(self, service: str, user: str) -> str | None:
        return self.store.get((service, user))

    def set_password(self, service: str, user: str, value: str) -> None:
        self.store[(service, user)] = value

    def delete_password(self, service: str, user: str) -> None:
        if (service, user) not in self.store:
            raise self.errors.PasswordDeleteError(user)
        del self.store[(service, user)]


@pytest.fixture(autouse=True)
def fake_keyring(monkeypatch: pytest.MonkeyPatch) -> FakeKeyring:
    fake = FakeKeyring()
    monkeypatch.setattr(config, "_keyring", lambda: fake)
    return fake


@pytest.fixture(autouse=True)
def hermetic_home(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> Path:
    home = tmp_path_factory.mktemp("home")
    monkeypatch.chdir(home)
    for spec in config.KEYS:
        monkeypatch.delenv(spec.setting, raising=False)
    for name in ("IOC_SCANNER_RULES", "IOC_SCANNER_ALLOWLIST", "IOC_SCANNER_FULL_URLS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(config.CONFIG_ENV_VAR, str(home / "config.toml"))
    monkeypatch.setenv("IOC_SCANNER_DB", str(home / "ioc-scanner.sqlite3"))
    monkeypatch.setenv("IOC_SCANNER_CACHE_DIR", str(home / "cache"))
    # The old-name migration must never look at (or tidy) the developer's real ioc-triage folders.
    from ioc_scanner import migrate

    legacy = (home / "legacy-data", home / "legacy-config")
    monkeypatch.setattr(migrate, "legacy_dirs", lambda: legacy)
    return home


@pytest.fixture
def cache(tmp_path: Path) -> Any:
    """A real SQLite cache in a temp file."""
    from ioc_scanner.engine.cache import Cache
    from ioc_scanner.storage import Database

    db = Database(tmp_path / "cache.sqlite3")
    yield Cache(db)
    db.close()


@pytest.fixture
def no_rate_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    """End-to-end CLI tests: give every source an unlimited bucket so a 4/min source
    (VirusTotal) doesn't make the test wait in real time."""
    from ioc_scanner.engine.ratelimit import UnlimitedBucket
    from ioc_scanner.engine.runner import Runner

    monkeypatch.setattr(Runner, "_bucket_for", lambda self, source: UnlimitedBucket())

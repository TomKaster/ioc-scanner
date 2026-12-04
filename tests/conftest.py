"""Test-wide guards. No test may touch the network (handoff ground rule): any attempt to open
a socket connection fails the test. HTTP sources are tested with respx, which never opens one.

The one exception is a literal loopback address: on Windows, asyncio's event loop builds its
self-pipe with ``socket.socketpair()``, which connects to 127.0.0.1. DNS stays blocked, so a
loopback exception can't be used to reach anything else.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Any

import pytest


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

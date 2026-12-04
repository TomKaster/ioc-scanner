"""Test-wide guards. No test may touch the network (handoff ground rule): any attempt to open
a socket connection fails the test. HTTP sources are tested with respx, which never opens one."""

from __future__ import annotations

import socket

import pytest


class NetworkAccessError(RuntimeError):
    pass


def _blocked(*_args: object, **_kwargs: object) -> None:
    raise NetworkAccessError("Network access is blocked in tests (use respx).")


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket.socket, "connect", _blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)

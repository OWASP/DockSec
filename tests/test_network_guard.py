"""Tests for the autouse outbound-network guard in tests/conftest.py."""

import socket
from typing import Any

import pytest

from tests import conftest


@pytest.mark.network
def test_blocked_raises(monkeypatch: Any, request: Any) -> None:
    nodeid = request.node.nodeid
    with monkeypatch.context() as mp:
        blocked = conftest._install_net_guard(mp, nodeid)
        with pytest.raises(OSError, match=r"example\.invalid") as gai_exc:
            socket.getaddrinfo("example.invalid", 443)
        assert nodeid in str(gai_exc.value)
        with socket.socket() as sock:
            with pytest.raises(OSError, match=r"192\.0\.2\.1") as conn_exc:
                sock.connect(("192.0.2.1", 443))
        assert nodeid in str(conn_exc.value)
    assert blocked == ["example.invalid", "192.0.2.1"]


@pytest.mark.network
def test_swallowed_fails_at_teardown(monkeypatch: Any, request: Any) -> None:
    # Exercise the teardown helper directly since pytester is not enabled.
    nodeid = request.node.nodeid
    with monkeypatch.context() as mp:
        blocked = conftest._install_net_guard(mp, nodeid)
        try:
            socket.getaddrinfo("api.first.org", 443)
        except OSError:
            # Swallowed on purpose, as docksec/epss.py does with network errors.
            pass
    with pytest.raises(pytest.fail.Exception, match=r"api\.first\.org") as exc:
        conftest._fail_if_blocked(nodeid, blocked)
    assert nodeid in str(exc.value)


def test_loopback_is_allowed() -> None:
    assert socket.getaddrinfo is not conftest._ORIG[0]
    assert socket.getaddrinfo("127.0.0.1", 0)
    assert socket.getaddrinfo("localhost", 0)
    assert conftest._is_loopback("::1")
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(2)
        addr = ("127.0.0.1", server.getsockname()[1])
        with socket.socket() as c1, socket.socket() as c2:
            c1.connect(addr)
            assert c2.connect_ex(addr) == 0


@pytest.mark.network
def test_network_marker_opts_out() -> None:
    assert socket.getaddrinfo is conftest._ORIG[0]
    assert socket.socket.connect is conftest._ORIG[1]
    assert socket.socket.connect_ex is conftest._ORIG[2]

"""Regression tests for loopback host detection (#597)."""

from docksec.chains import is_loopback_host


def test_is_loopback_host_accepts_full_loopback_range() -> None:
    assert is_loopback_host("127.0.0.1")
    assert is_loopback_host("127.0.0.2")
    assert is_loopback_host("127.255.255.254")
    assert is_loopback_host("localhost")
    assert is_loopback_host("::1")
    assert is_loopback_host("[::1]")


def test_is_loopback_host_rejects_non_loopback_and_invalid() -> None:
    assert not is_loopback_host(None)
    assert not is_loopback_host("")
    assert not is_loopback_host("0.0.0.0")
    assert not is_loopback_host("192.168.1.10")
    assert not is_loopback_host("${BIND_IP}")

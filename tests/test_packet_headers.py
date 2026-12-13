"""Tests for decoding the IPv4 and TCP headers."""

import pytest

from packets import make_packet
from sniffer.packet_headers import parse_ipv4, parse_tcp


def test_parse_ipv4_and_tcp():
    """Addresses, ports, protocol and payload are decoded correctly."""
    packet = make_packet(
        b"hello", src="1.2.3.4", dst="5.6.7.8", sport=1234, dport=80
    )
    proto, src, dst, segment = parse_ipv4(packet)
    assert (proto, src, dst) == (6, "1.2.3.4", "5.6.7.8")
    assert parse_tcp(segment) == (1234, 80, b"hello")


def test_too_short_packets():
    """Headers shorter than 20 bytes raise ValueError."""
    with pytest.raises(ValueError):
        parse_ipv4(b"\x45\x00")
    with pytest.raises(ValueError):
        parse_tcp(b"\x00" * 10)

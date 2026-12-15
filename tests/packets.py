"""Helper that builds fake IPv4/TCP packets for the tests."""

import socket

from sniffer.packet_headers import IPv4Header, TCPHeader


def make_packet(payload, src="10.0.0.2", dst="93.184.216.34",
                sport=50000, dport=80, proto=6):
    """Build a raw IPv4 packet with a TCP header and a payload.

    The headers are filled with ctypes, so every field of 16 bits is
    turned into network byte order with htons.

    Args:
        payload: The bytes to put after the TCP header.
        src: Source IP address.
        dst: Destination IP address.
        sport: Source port.
        dport: Destination port.
        proto: IP protocol number, 6 for TCP.

    Returns:
        The packet as bytes, as a raw socket would receive it.
    """
    tcp = TCPHeader(
        sport=socket.htons(sport),
        dport=socket.htons(dport),
        off_flags=socket.htons(5 << 12),
        win=socket.htons(65535),
    )
    ip = IPv4Header(
        ver_ihl=0x45,
        total_len=socket.htons(40 + len(payload)),
        ttl=64,
        proto=proto,
        src=tuple(socket.inet_aton(src)),
        dst=tuple(socket.inet_aton(dst)),
    )
    return bytes(ip) + bytes(tcp) + payload

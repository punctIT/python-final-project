"""Helper that builds fake IPv4/TCP packets for the tests."""

import socket
import struct


def make_packet(payload, src="10.0.0.2", dst="93.184.216.34",
                sport=50000, dport=80, proto=6):
    """Build a raw IPv4 packet with a TCP header and a payload.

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
    tcp = struct.pack("!HHIIHHHH", sport, dport, 0, 0, 5 << 12, 65535, 0, 0)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 40 + len(payload), 0, 0, 64, proto, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    return ip + tcp + payload

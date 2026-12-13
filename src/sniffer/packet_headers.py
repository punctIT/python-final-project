"""Decoding of IPv4 and TCP headers with ctypes."""

import ctypes
import socket


class IPv4Header(ctypes.Structure):
    """Layout of the fixed 20-byte IPv4 header, in network byte order."""

    _pack_ = 1
    _fields_ = [
        ("ver_ihl", ctypes.c_uint8),
        ("tos", ctypes.c_uint8),
        ("total_len", ctypes.c_uint16),
        ("ident", ctypes.c_uint16),
        ("frag", ctypes.c_uint16),
        ("ttl", ctypes.c_uint8),
        ("proto", ctypes.c_uint8),
        ("chk", ctypes.c_uint16),
        ("src", ctypes.c_ubyte * 4),
        ("dst", ctypes.c_ubyte * 4),
    ]


class TCPHeader(ctypes.Structure):
    """Layout of the fixed 20-byte TCP header, in network byte order."""

    _pack_ = 1
    _fields_ = [
        ("sport", ctypes.c_uint16),
        ("dport", ctypes.c_uint16),
        ("seq", ctypes.c_uint32),
        ("ack", ctypes.c_uint32),
        ("off_flags", ctypes.c_uint16),
        ("win", ctypes.c_uint16),
        ("chk", ctypes.c_uint16),
        ("urg", ctypes.c_uint16),
    ]


def parse_ipv4(data):
    """Split an IPv4 packet into its main header fields and payload.

    Args:
        data: The raw packet, starting with the IPv4 header.

    Returns:
        A tuple (proto, src, dst, payload): the protocol number, the
        source and destination addresses as strings and the bytes that
        follow the header.

    Raises:
        ValueError: If the packet is shorter than 20 bytes.
    """
    if len(data) < 20:
        raise ValueError("IPv4 header too short")
    header = IPv4Header.from_buffer_copy(data[:20])
    total_len = socket.ntohs(header.total_len) or len(data)
    ihl = (header.ver_ihl & 0x0F) * 4
    src = socket.inet_ntoa(bytes(header.src))
    dst = socket.inet_ntoa(bytes(header.dst))
    return (
        header.proto,
        src,
        dst,
        data[ihl:total_len]
    )


def parse_tcp(data):
    """Split a TCP segment into its ports and payload.

    Args:
        data: The TCP segment, starting with the TCP header.

    Returns:
        A tuple (sport, dport, payload): the source and destination ports
        and the bytes that follow the header.

    Raises:
        ValueError: If the segment is shorter than 20 bytes.
    """
    if len(data) < 20:
        raise ValueError("TCP header too short")
    header = TCPHeader.from_buffer_copy(data[:20])
    sport = socket.ntohs(header.sport)
    dport = socket.ntohs(header.dport)
    hdr_len = (socket.ntohs(header.off_flags) >> 12) * 4
    return (
        sport,
        dport,
        data[hdr_len:]
    )

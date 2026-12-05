import ctypes,socket


class IPv4Header(ctypes.Structure):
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
    if len(data) < 20:
        raise ValueError("IPv4 header too short")
    header = IPv4Header.from_buffer_copy(data[:20])
    version = header.ver_ihl >> 4
    if version != 4:
        raise ValueError(f"Not an IPv4 packet (version {version})")
    ihl = (header.ver_ihl & 0x0F) * 4
    if ihl < 20 or ihl > len(data):
        raise ValueError(f"Invalid IPv4 header length {ihl}")
    total_len = socket.ntohs(header.total_len)
    if total_len == 0 or total_len > len(data):
        total_len = len(data)
    elif total_len < ihl:
        raise ValueError(f"IPv4 total length {total_len} is smaller than its header")
    src = socket.inet_ntoa(bytes(header.src))
    dst = socket.inet_ntoa(bytes(header.dst))
    return (
        header.proto,
        src,
        dst,
        data[ihl:total_len]
    )


def parse_tcp(data):
    if len(data) < 20:
        raise ValueError("TCP header too short")
    header = TCPHeader.from_buffer_copy(data[:20])
    sport = socket.ntohs(header.sport)
    dport = socket.ntohs(header.dport)
    seq = socket.ntohl(header.seq)
    ack = socket.ntohl(header.ack)
    off_flags = socket.ntohs(header.off_flags)
    hdr_len = ((off_flags >> 12) & 0xF) * 4
    if hdr_len < 20 or hdr_len > len(data):
        raise ValueError(f"Invalid TCP header length {hdr_len}")
    flags = off_flags & 0x1FF
    return (
        sport,
        dport,
        seq,
        ack,
        flags,
        data[hdr_len:]
    )

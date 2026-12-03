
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
    header = IPv4Header.from_buffer_copy(data[:20])
    total_len = socket.ntohs(header.total_len)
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
    if len(data) < 20:
        raise ValueError("TCP header too short")

    header = TCPHeader.from_buffer_copy(data[:20])

    sport = socket.ntohs(header.sport)
    dport = socket.ntohs(header.dport)

    seq = socket.ntohl(header.seq)
    ack = socket.ntohl(header.ack)

    off_flags = socket.ntohs(header.off_flags)

    hdr_len = ((off_flags >> 12) & 0xF) * 4
    flags = off_flags & 0x1FF

    return (
        sport,
        dport,
        seq,
        ack,
        flags,
        data[hdr_len:]
    )
import socket, struct, threading
import shared as sh

from capture_engine import CaptureEngine

def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("8.8.8.8", 80))
    ip = s.getsockname()[0]
    s.close()
    return ip

LOCAL_IP = get_local_ip()


def parse_ipv4(data):
    ver_ihl, tos, total_len, ident, frag, ttl, proto, chk, src, dst = \
        struct.unpack("!BBHHHBBH4s4s", data[:20])
    ihl = (ver_ihl & 0x0F) * 4
    return proto, socket.inet_ntoa(src), socket.inet_ntoa(dst), data[ihl:total_len]

def parse_tcp(data):
    sport, dport, seq, ack, off_flags, win, chk, urg = \
        struct.unpack("!HHLLHHHH", data[:20])
    hdr_len = (off_flags >> 12) * 4
    flags = off_flags & 0x1FF
    return sport, dport, seq, ack, flags, data[hdr_len:]


def process():
    while True:
        data = sh.pkts.get()
        proto, src, dst, payload = parse_ipv4(data)
        if proto != 6 or len(payload) < 20:                 # doar TCP
            continue
        direction = "OUT" if src == LOCAL_IP else "IN"
        sp, dp, seq, ack, flags, app = parse_tcp(payload)
        names = [n for b, n in [(0x02,"SYN"),(0x10,"ACK"),(0x01,"FIN"),
                                (0x04,"RST"),(0x08,"PSH")] if flags & b]
        print(f"[{direction}] {src}:{sp} -> {dst}:{dp} "
              f"seq={seq} ack={ack} {'|'.join(names)} len={len(app)}")

threading.Thread(target=process, daemon=True).start()

if __name__=="__main__":
    capture_engine = CaptureEngine()
    capture_engine.set_LOCAL_IP(LOCAL_IP).set_queue(sh.pkts).capture()
   



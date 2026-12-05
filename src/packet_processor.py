import queue
import time

from http_reassembler import HTTP_METHODS, HttpReassembler
from packet_headers import parse_ipv4, parse_tcp

TCP_FLAGS = [
    (0x02, "SYN"),
    (0x10, "ACK"),
    (0x01, "FIN"),
    (0x04, "RST"),
    (0x08, "PSH"),
]
TCP_FIN = 0x01
TCP_RST = 0x04
SWEEP_INTERVAL = 0.5


class PacketProccesator:
    def __init__(self):
        self.pkts = None
        self.http_queue = None
        self.LOCAL_IP = None
        self.reassembler = HttpReassembler()
        self.error_count = 0
        self.last_error = None

    def set_pkts(self,pkts)->PacketProccesator:
        self.pkts=pkts
        return self
    def set_http_queue(self,queue)->PacketProccesator:
        self.http_queue=queue
        return self
    def set_LOCAL_IP(self,LOCAL_IP)->PacketProccesator:
        self.LOCAL_IP = LOCAL_IP
        return self

    def process(self):
        if self.pkts is None:
            raise ValueError("The packet queue has not been set.")
        if self.http_queue is None:
            raise ValueError("The HTTP queue has not been set.")
        last_sweep = time.monotonic()
        while True:
            try:
                item = self.pkts.get(timeout=SWEEP_INTERVAL)
            except queue.Empty:
                item = None
            try:
                if item is not None:
                    self._handle_packet(*item)
                now = time.monotonic()
                if now - last_sweep >= SWEEP_INTERVAL:
                    last_sweep = now
                    for request in self.reassembler.flush_expired(now):
                        self._publish(*request)
            except Exception as error:
                self.error_count += 1
                self.last_error = f"{type(error).__name__}: {error}"

    def _handle_packet(self, timestamp, data):
        proto, src, dst, segment = parse_ipv4(data)
        if proto != 6:
            return
        sp, dp, seq, ack, flags, app = parse_tcp(segment)
        key = (src, sp, dst, dp)
        if not app.startswith(HTTP_METHODS) and not self.reassembler.is_tracking(key):
            return
        direction = "OUT" if src == self.LOCAL_IP else "IN"
        names = tuple(name for bit, name in TCP_FLAGS if flags & bit)
        meta = (timestamp, direction, src, sp, dst, dp, seq, ack, names)
        closing = bool(flags & (TCP_FIN | TCP_RST))
        for request in self.reassembler.feed(key, seq, app, closing, time.monotonic(), meta):
            self._publish(*request)

    def _publish(self, meta, request, complete):
        timestamp, direction, src, sp, dst, dp, seq, ack, flags = meta
        request_line = request.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
        self.http_queue.put((
            timestamp,
            direction,
            src,
            sp,
            dst,
            dp,
            request_line,
            seq,
            ack,
            flags,
            len(request),
            request,
            complete,
        ))

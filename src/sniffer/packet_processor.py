import time

from sniffer.http_request import HttpRequest, request_is_complete, starts_http_request
from sniffer.packet_headers import parse_ipv4, parse_tcp

REQUEST_TIMEOUT = 1.0


class PacketProccesator:
    def __init__(self):
        self.pkts = None
        self.http_queue = None
        self.pending = {}

    def set_pkts(self,pkts)->PacketProccesator:
        self.pkts=pkts
        return self
    def set_http_queue(self,queue)->PacketProccesator:
        self.http_queue=queue
        return self

    def process(self):
        if self.pkts is None:
            raise ValueError("The packet queue has not been set.")
        if self.http_queue is None:
            raise ValueError("The HTTP queue has not been set.")
        while True:
            try:
                timestamp, data = self.pkts.get(timeout=REQUEST_TIMEOUT)
                self.handle_packet(timestamp, data)
            except Exception:
                pass
            self.publish_old_requests()

    def handle_packet(self, timestamp, data):
        proto, src, dst, segment = parse_ipv4(data)
        if proto != 6:
            return
        sport, dport, payload = parse_tcp(segment)
        key = (src, sport, dst, dport)
        if starts_http_request(payload):
            if key in self.pending:
                self.publish(key)
            self.pending[key] = (timestamp, payload)
        elif key in self.pending and payload:
            start_time, raw = self.pending[key]
            self.pending[key] = (start_time, raw + payload)
        else:
            return
        if request_is_complete(self.pending[key][1]):
            self.publish(key)

    def publish_old_requests(self):
        now = time.time()
        for key in list(self.pending):
            if now - self.pending[key][0] > REQUEST_TIMEOUT:
                self.publish(key)

    def publish(self, key):
        timestamp, raw = self.pending.pop(key)
        src, sport, dst, dport = key
        self.http_queue.put(HttpRequest(timestamp, src, sport, dst, dport, raw))

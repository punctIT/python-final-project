"""Filtering of captured packets and reassembly of HTTP requests."""

import time

from sniffer.http_request import (
    HttpRequest,
    request_is_complete,
    starts_http_request,
)
from sniffer.packet_headers import parse_ipv4, parse_tcp

REQUEST_TIMEOUT = 1.0


class PacketProccesator:
    """Turn the captured packets into HTTP requests.

    Packets are read from one queue and every HTTP request found is put
    into another queue as an HttpRequest. A request split over several
    TCP segments waits in pending until it is complete or too old.
    """

    def __init__(self):
        """Create a processor with no queues set and nothing pending."""
        self.pkts = None
        self.http_queue = None
        self.pending = {}

    def set_pkts(self, pkts) -> PacketProccesator:
        """Set the queue with the captured packets.

        Args:
            pkts: A queue.Queue of (timestamp, data) tuples.

        Returns:
            The processor itself, so calls can be chained.
        """
        self.pkts = pkts
        return self

    def set_http_queue(self, queue) -> PacketProccesator:
        """Set the queue that receives the HTTP requests.

        Args:
            queue: A queue.Queue that gets HttpRequest objects.

        Returns:
            The processor itself, so calls can be chained.
        """
        self.http_queue = queue
        return self

    def process(self):
        """Handle the packets from the packet queue forever.

        Broken packets are skipped, so the loop never stops. Requests
        that wait longer than REQUEST_TIMEOUT are published as they are.

        Raises:
            ValueError: If one of the two queues has not been set.
        """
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
        """Add one packet to the HTTP request it belongs to.

        Packets that are not TCP, or that neither start an HTTP request
        nor continue a pending one, are ignored. A request is published
        as soon as it is complete.

        Args:
            timestamp: Capture time of the packet.
            data: The raw IPv4 packet.

        Raises:
            ValueError: If the packet headers are too short.
        """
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
        """Publish the pending requests older than REQUEST_TIMEOUT."""
        now = time.time()
        for key in list(self.pending):
            if now - self.pending[key][0] > REQUEST_TIMEOUT:
                self.publish(key)

    def publish(self, key):
        """Move a pending request to the HTTP queue.

        Args:
            key: The connection tuple (src, sport, dst, dport).
        """
        timestamp, raw = self.pending.pop(key)
        src, sport, dst, dport = key
        request = HttpRequest(timestamp, src, sport, dst, dport, raw)
        self.http_queue.put(request)

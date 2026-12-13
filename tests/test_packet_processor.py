"""Tests for turning raw packets into HTTP requests."""

import queue
import threading
import time

from packets import make_packet
from sniffer.packet_processor import PacketProccesator

POST = (
    b"POST /api HTTP/1.1\r\n"
    b"Host: a.com\r\n"
    b"Content-Length: 11\r\n"
    b"\r\n"
    b"hello world"
)


def make_processor():
    """Return a processor with an empty HTTP queue."""
    return PacketProccesator().set_http_queue(queue.Queue())


def test_finds_http_on_any_port():
    """HTTP requests are found on ports other than 80 too."""
    processor = make_processor()
    packet = make_packet(b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\n", dport=8080)
    processor.handle_packet(1.0, packet)
    request = processor.http_queue.get_nowait()
    assert request.url == "http://a.com/"
    assert request.dport == 8080
    assert request.timestamp == 1.0


def test_ignores_other_traffic():
    """Non-HTTP TCP payloads and non-TCP packets are ignored."""
    processor = make_processor()
    processor.handle_packet(0, make_packet(b"\x16\x03\x01", dport=443))
    udp = make_packet(b"GET / HTTP/1.1\r\n\r\n", proto=17)
    processor.handle_packet(0, udp)
    assert processor.http_queue.empty()


def test_joins_request_from_two_packets():
    """A request split over two packets is published once, joined."""
    processor = make_processor()
    processor.handle_packet(0, make_packet(POST[:30]))
    assert processor.http_queue.empty()
    processor.handle_packet(0, make_packet(POST[30:]))
    assert processor.http_queue.get_nowait().body == b"hello world"


def test_publishes_unfinished_request_after_timeout():
    """An incomplete request is published after the timeout."""
    processor = make_processor()
    processor.handle_packet(time.time() - 5, make_packet(POST[:-3]))
    processor.publish_old_requests()
    assert processor.http_queue.get_nowait().body == b"hello wo"


def test_no_loss_and_no_crash_under_load():
    """Under heavy load no request is lost and broken packets are skipped."""
    pkts = queue.Queue()
    processor = make_processor().set_pkts(pkts)
    worker = threading.Thread(target=processor.process, daemon=True)
    worker.start()
    for i in range(50000):
        request = f"GET /{i} HTTP/1.1\r\n\r\n".encode()
        pkts.put((time.time(), make_packet(request)))
        pkts.put((time.time(), b"broken packet"))
    paths = {processor.http_queue.get(timeout=10).path for _ in range(50000)}
    assert len(paths) == 50000
    assert worker.is_alive()

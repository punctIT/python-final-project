import queue
import threading
import time

from packets import make_packet
from sniffer.packet_processor import PacketProccesator

POST = b"POST /api HTTP/1.1\r\nHost: a.com\r\nContent-Length: 11\r\n\r\nhello world"


def make_processor():
    return PacketProccesator().set_http_queue(queue.Queue())


def test_finds_http_on_any_port():
    processor = make_processor()
    processor.handle_packet(1.0, make_packet(b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\n", dport=8080))
    request = processor.http_queue.get_nowait()
    assert request.url == "http://a.com/"
    assert request.dport == 8080
    assert request.timestamp == 1.0


def test_ignores_other_traffic():
    processor = make_processor()
    processor.handle_packet(0, make_packet(b"\x16\x03\x01", dport=443))
    processor.handle_packet(0, make_packet(b"GET / HTTP/1.1\r\n\r\n", proto=17))
    assert processor.http_queue.empty()


def test_joins_request_from_two_packets():
    processor = make_processor()
    processor.handle_packet(0, make_packet(POST[:30]))
    assert processor.http_queue.empty()
    processor.handle_packet(0, make_packet(POST[30:]))
    assert processor.http_queue.get_nowait().body == b"hello world"


def test_publishes_unfinished_request_after_timeout():
    processor = make_processor()
    processor.handle_packet(time.time() - 5, make_packet(POST[:-3]))
    processor.publish_old_requests()
    assert processor.http_queue.get_nowait().body == b"hello wo"


def test_no_loss_and_no_crash_under_load():
    pkts = queue.Queue()
    processor = make_processor().set_pkts(pkts)
    worker = threading.Thread(target=processor.process, daemon=True)
    worker.start()
    for i in range(50000):
        pkts.put((time.time(), make_packet(f"GET /{i} HTTP/1.1\r\n\r\n".encode())))
        pkts.put((time.time(), b"broken packet"))
    paths = {processor.http_queue.get(timeout=10).path for _ in range(50000)}
    assert len(paths) == 50000
    assert worker.is_alive()

import queue
import socket
import threading

from capture_engine import CaptureEngine
from packet_processor import PacketProccesator
from tui import TUI


def get_local_ip():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]


LOCAL_IP = get_local_ip()

if __name__ == "__main__":
    pkts = queue.Queue()
    http_packets = queue.Queue()
    capture_engine = CaptureEngine()
    capture_engine.set_LOCAL_IP(LOCAL_IP)
    capture_engine.set_queue(pkts)
    packet_processor = PacketProccesator()
    packet_processor.set_http_queue(http_packets)
    packet_processor.set_LOCAL_IP(LOCAL_IP)
    packet_processor.set_pkts(pkts)
    threading.Thread(target=capture_engine.capture, daemon=True).start()
    threading.Thread(target=packet_processor.process, daemon=True).start()
    TUI(http_packets, packet_processor).run()

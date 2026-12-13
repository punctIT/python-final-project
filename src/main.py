"""Entry point of the HTTP packet sniffer.

Starts the capture thread and the processing thread, then runs the
terminal interface in the main thread.
"""

import queue
import socket
import threading

from sniffer.capture_engine import CaptureEngine
from sniffer.packet_processor import PacketProccesator
from tui.app import TUI


def get_local_ip():
    """Return the IPv4 address of the interface used for outside traffic.

    Returns:
        The local IP address as a string, for example "192.168.1.10".
    """
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]


LOCAL_IP = get_local_ip()

if __name__ == "__main__":
    pkts = queue.Queue()
    http_packets = queue.Queue()
    capture_engine = CaptureEngine()
    capture_engine.set_local_ip(LOCAL_IP)
    capture_engine.set_queue(pkts)
    packet_processor = PacketProccesator()
    packet_processor.set_http_queue(http_packets)
    packet_processor.set_pkts(pkts)
    threading.Thread(target=capture_engine.capture, daemon=True).start()
    threading.Thread(target=packet_processor.process, daemon=True).start()
    TUI(http_packets, capture_engine).run()

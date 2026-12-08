import socket as sk
import time


class CaptureEngine:
    def __init__(self):
        self.RECEIVE_BUFFER_SIZE = 64 * 1024 * 1024
        self.MAX_PACKET_SIZE = 65535
        self.LOCAL_IP = None
        self.queue = None
        self.error = None

    def set_LOCAL_IP(self, LOCAL_IP) -> CaptureEngine:
        self.LOCAL_IP = LOCAL_IP
        return self

    def set_queue(self, queue) -> CaptureEngine:
        self.queue = queue
        return self

    def capture(self):
        try:
            self.start_capture()
        except PermissionError:
            self.error = "Capture failed: run the program as Administrator"
        except Exception as error:
            self.error = f"Capture failed: {error}"

    def start_capture(self):
        if self.queue is None:
            raise ValueError("The packet queue has not been set.")
        if self.LOCAL_IP is None:
            raise ValueError("The local IP address has not been set.")
        s = sk.socket(
            sk.AF_INET,
            sk.SOCK_RAW,
            sk.IPPROTO_IP
        )
        s.setsockopt(
            sk.SOL_SOCKET,
            sk.SO_RCVBUF,
            self.RECEIVE_BUFFER_SIZE
        )
        s.bind((self.LOCAL_IP, 0))
        s.setsockopt(
            sk.IPPROTO_IP,
            sk.IP_HDRINCL,
            1
        )
        s.ioctl(
            sk.SIO_RCVALL,
            sk.RCVALL_ON
        )
        try:
            while True:
                data, _ = s.recvfrom(self.MAX_PACKET_SIZE)
                self.queue.put((time.time(), data))
        finally:
            s.ioctl(
                sk.SIO_RCVALL,
                sk.RCVALL_OFF
            )

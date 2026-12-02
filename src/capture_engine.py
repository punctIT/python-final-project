import socket as sk


class CaptureEngine:
    def __init__(self):
        self.LOCAL_IP = None
        self.queue = None

    def set_LOCAL_IP(self, LOCAL_IP) -> CaptureEngine:
        self.LOCAL_IP = LOCAL_IP
        return self

    def set_queue(self, queue) -> CaptureEngine:
        self.queue = queue
        return self

    def capture(self):
        s = sk.socket(
            sk.AF_INET, 
            sk.SOCK_RAW, 
            sk.IPPROTO_IP
        )
        s.setsockopt(
            sk.SOL_SOCKET, 
            sk.SO_RCVBUF, 
            64 * 1024 * 1024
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
                data, _ = s.recvfrom(65535)
                self.queue.put(data)
        finally:
            s.ioctl(
                sk.SIO_RCVALL, 
                sk.RCVALL_OFF
            )


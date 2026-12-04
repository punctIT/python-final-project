

from packet_headers import parse_ipv4,parse_tcp

HTTP_METHODS = (
    b"GET ", b"POST ", b"PUT ", b"DELETE ",
    b"HEAD ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE "
)

TCP_FLAGS = [
    (0x02, "SYN"),
    (0x10, "ACK"),
    (0x01, "FIN"),
    (0x04, "RST"),
    (0x08, "PSH"),
]

class PacketProccesator:
    def __init__(self):
        self.pkts = None
        self.http_queue = None
        self.LOCAL_IP = None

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
        while True:
            data = self.pkts.get()
            proto, src, dst, payload = parse_ipv4(data)
            if proto != 6 or len(payload) < 20:
                continue
            if src == self.LOCAL_IP:
                direction = "OUT"
            else:
                direction = "IN"
            sp, dp, seq, ack, flags, app = parse_tcp(payload)
            if dp != 80 or not app.startswith(HTTP_METHODS):
                continue
            names = []
            for bit, name in TCP_FLAGS:
                if flags & bit:
                    names.append(name)
        
            request_line = app.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
            packet_info = (
                direction,
                src,
                sp,
                dst,
                dp,
                request_line,
                seq,
                ack,
                tuple(names),
                len(app),
            )
            self.http_queue.put(packet_info)


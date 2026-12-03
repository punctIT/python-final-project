

from packet_headers import parse_ipv4,parse_tcp




class PacketProccesator:
    def __init__(self):
        self.HTTP_METHODS = (
            b"GET ", b"POST ", b"PUT ", b"DELETE ",
            b"HEAD ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE "
        )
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
        #TO DO verifiacri
        while True:
            data = self.pkts.get()
            proto, src, dst, payload = parse_ipv4(data)
            if proto != 6 or len(payload) < 20:                 # doar TCP
                continue
            direction = "OUT" if src == self.LOCAL_IP else "IN"
            sp, dp, seq, ack, flags, app = parse_tcp(payload)
            if dp != 80 or not app.startswith(self.HTTP_METHODS):
                continue

            names = [n for b, n in [(0x02,"SYN"),(0x10,"ACK"),(0x01,"FIN"),
                                    (0x04,"RST"),(0x08,"PSH")] if flags & b]
            request_line = app.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
            self.http_queue.put(f"[{direction}] {src}:{sp} -> {dst}:{dp} " +f"{request_line} seq={seq} ack={ack} {'|'.join(names)} len={len(app)}")


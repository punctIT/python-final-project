import re

HTTP_METHODS = (
    b"GET ", b"POST ", b"PUT ", b"DELETE ",
    b"HEAD ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE "
)
REQUEST_LINE = re.compile(
    rb"(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE) [^ \r\n]+ HTTP/\d(?:\.\d)?"
)
CONTENT_LENGTH = re.compile(rb"\r\ncontent-length:[ \t]*(\d+)", re.IGNORECASE)
CHUNKED = re.compile(rb"\r\ntransfer-encoding:[^\r\n]*chunked", re.IGNORECASE)
SEQ_MOD = 1 << 32


def seq_diff(a, b):
    diff = (a - b) % SEQ_MOD
    return diff - SEQ_MOD if diff >= SEQ_MOD // 2 else diff


def _valid_request_line(buf, line_end):
    return REQUEST_LINE.fullmatch(buf, 0, line_end) is not None


def _starts_request(payload):
    line_end = payload.find(b"\r\n")
    return line_end >= 0 and _valid_request_line(payload, line_end)


def _chunked_end(buf, pos):
    while True:
        line_end = buf.find(b"\r\n", pos)
        if line_end < 0:
            return None
        size_field = bytes(buf[pos:line_end]).split(b";", 1)[0].strip()
        try:
            size = int(size_field, 16)
        except ValueError:
            return -1
        pos = line_end + 2
        if size == 0:
            if buf[pos:pos + 2] == b"\r\n":
                return pos + 2
            trailers_end = buf.find(b"\r\n\r\n", pos)
            return None if trailers_end < 0 else trailers_end + 4
        if len(buf) < pos + size + 2:
            return None
        pos += size + 2


def request_end(buf):
    line_end = buf.find(b"\r\n")
    if line_end < 0:
        return None
    if not _valid_request_line(buf, line_end):
        return -1
    header_end = buf.find(b"\r\n\r\n")
    if header_end < 0:
        return None
    head = buf[:header_end + 2]
    body_start = header_end + 4
    if CHUNKED.search(head):
        return _chunked_end(buf, body_start)
    match = CONTENT_LENGTH.search(head)
    if match is None:
        return body_start
    end = body_start + int(match.group(1))
    return end if len(buf) >= end else None


def plausible_request(data):
    line_end = data.find(b"\r\n")
    if line_end >= 0:
        return _valid_request_line(data, line_end)
    return data.startswith(HTTP_METHODS) and data.isascii()


class _Stream:
    __slots__ = ("next_seq", "buffer", "meta", "out_of_order", "last_seen")

    def __init__(self):
        self.next_seq = 0
        self.buffer = bytearray()
        self.meta = None
        self.out_of_order = {}
        self.last_seen = 0.0

    def begin(self, seq, payload, meta):
        self.buffer = bytearray(payload)
        self.meta = meta
        self.next_seq = (seq + len(payload)) % SEQ_MOD
        self.out_of_order.clear()

    def append(self, seq, payload):
        already_have = seq_diff(self.next_seq, seq)
        if 0 <= already_have < len(payload):
            self.buffer += payload[already_have:]
            self.next_seq = (seq + len(payload)) % SEQ_MOD

    def drain_out_of_order(self):
        progressed = True
        while self.out_of_order and progressed:
            progressed = False
            for seq in list(self.out_of_order):
                if seq_diff(self.next_seq, seq) >= 0:
                    self.append(seq, self.out_of_order.pop(seq))
                    progressed = True

    def reset(self):
        self.meta = None
        self.buffer = bytearray()
        self.out_of_order.clear()


class HttpReassembler:
    def __init__(
        self,
        request_timeout=1.0,
        idle_timeout=30.0,
        max_request_size=1024 * 1024,
        max_out_of_order=64,
        max_streams=10000,
    ):
        self.request_timeout = request_timeout
        self.idle_timeout = idle_timeout
        self.max_request_size = max_request_size
        self.max_out_of_order = max_out_of_order
        self.max_streams = max_streams
        self._streams = {}

    def is_tracking(self, key):
        return key in self._streams

    def feed(self, key, seq, payload, closing, now, meta):
        completed = []
        stream = self._streams.get(key)
        if payload:
            if stream is None:
                if payload.startswith(HTTP_METHODS) and len(self._streams) < self.max_streams:
                    stream = self._streams[key] = _Stream()
                    stream.begin(seq, payload, meta)
            elif stream.meta is None:
                if seq_diff(seq, stream.next_seq) >= 0 and payload.startswith(HTTP_METHODS):
                    stream.begin(seq, payload, meta)
            elif seq_diff(seq, stream.next_seq) <= 0:
                stream.append(seq, payload)
                stream.drain_out_of_order()
            elif _starts_request(payload):
                completed.extend(self._take_incomplete(stream))
                stream.begin(seq, payload, meta)
            elif len(stream.out_of_order) < self.max_out_of_order:
                stream.out_of_order[seq] = payload
            if stream is not None:
                stream.last_seen = now
                completed.extend(self._extract(stream))
        if closing and stream is not None:
            if stream.meta is not None:
                completed.extend(self._take_incomplete(stream))
            del self._streams[key]
        return completed

    def flush_expired(self, now):
        completed = []
        for key, stream in list(self._streams.items()):
            idle = now - stream.last_seen
            if stream.meta is not None and idle >= self.request_timeout:
                completed.extend(self._take_incomplete(stream))
            elif stream.meta is None and idle >= self.idle_timeout:
                del self._streams[key]
        return completed

    def _take_incomplete(self, stream):
        meta, data = stream.meta, bytes(stream.buffer)
        stream.reset()
        if plausible_request(data):
            return [(meta, data, False)]
        return []

    def _extract(self, stream):
        completed = []
        while stream.meta is not None:
            end = request_end(stream.buffer)
            if end is None:
                if len(stream.buffer) >= self.max_request_size:
                    completed.extend(self._take_incomplete(stream))
                break
            if end < 0:
                completed.extend(self._take_incomplete(stream))
                break
            completed.append((stream.meta, bytes(stream.buffer[:end]), True))
            rest = stream.buffer[end:]
            if rest.startswith(HTTP_METHODS):
                stream.buffer = rest
            else:
                stream.reset()
        return completed

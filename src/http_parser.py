import json
from urllib.parse import parse_qsl, urlsplit

HEX_PREVIEW_LIMIT = 2048


class ParsedRequest:
    def __init__(self, method, target, version, headers, body, headers_complete):
        self.method = method
        self.target = target
        self.version = version
        self.headers = headers
        self.body = body
        self.headers_complete = headers_complete
        self.body_truncated = False

    def header(self, name, default=None):
        name = name.lower()
        for key, value in self.headers:
            if key.lower() == name:
                return value
        return default

    def url(self):
        if self.method == "CONNECT" or self.target.startswith(("http://", "https://")):
            return self.target
        host = self.header("Host")
        if host is None:
            return self.target
        return f"http://{host}{self.target}"

    def path(self):
        return urlsplit(self.target).path or self.target

    def query_params(self):
        return parse_qsl(urlsplit(self.target).query, keep_blank_values=True)

    def content_type(self):
        return (self.header("Content-Type") or "").split(";", 1)[0].strip().lower()

    def mode(self):
        return self.header("Sec-Fetch-Mode") or "not sent"

    def connection(self):
        value = self.header("Connection")
        if value:
            return value
        if self.version == "HTTP/1.0":
            return "close (HTTP/1.0 default)"
        return "keep-alive (HTTP/1.1 default)"

    def body_encoding(self):
        if self.is_chunked():
            return "chunked"
        length = self.header("Content-Length")
        if length is not None:
            return f"Content-Length: {length}"
        return "none"

    def is_chunked(self):
        return "chunked" in (self.header("Transfer-Encoding") or "").lower()


def _parse_headers(lines):
    headers = []
    for line in lines:
        text = line.decode("latin-1")
        if text[:1] in (" ", "\t") and headers:
            name, value = headers[-1]
            headers[-1] = (name, f"{value} {text.strip()}")
        elif ":" in text:
            name, value = text.split(":", 1)
            headers.append((name.strip(), value.strip()))
        elif text:
            headers.append(("(malformed)", text))
    return headers


def _dechunk(data):
    body = bytearray()
    pos = 0
    while True:
        line_end = data.find(b"\r\n", pos)
        if line_end < 0:
            return bytes(body), True
        try:
            size = int(data[pos:line_end].split(b";", 1)[0].strip(), 16)
        except ValueError:
            return bytes(body), True
        if size == 0:
            return bytes(body), False
        start = line_end + 2
        body += data[start:start + size]
        if len(data) < start + size + 2:
            return bytes(body), True
        pos = start + size + 2


def parse_request(raw):
    head_end = raw.find(b"\r\n\r\n")
    if head_end < 0:
        head, body, headers_complete = raw, b"", False
    else:
        head, body, headers_complete = raw[:head_end], raw[head_end + 4:], True
    lines = head.split(b"\r\n")
    parts = lines[0].decode("latin-1").split(" ", 2)
    parts += [""] * (3 - len(parts))
    method, target, version = parts
    request = ParsedRequest(method, target, version, _parse_headers(lines[1:]), body, headers_complete)
    if request.is_chunked():
        request.body, request.body_truncated = _dechunk(body)
    else:
        length = request.header("Content-Length", "")
        request.body_truncated = length.isdigit() and len(body) < int(length)
    request.body_truncated = request.body_truncated or not headers_complete
    return request


def _printable(text):
    return all(char.isprintable() or char in "\r\n\t" for char in text[:4096])


def hex_dump(data, limit=HEX_PREVIEW_LIMIT):
    lines = []
    for offset in range(0, min(len(data), limit), 16):
        chunk = data[offset:offset + 16]
        hex_part = " ".join(f"{byte:02x}" for byte in chunk)
        ascii_part = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in chunk)
        lines.append(f"{offset:08x}  {hex_part:<47}  {ascii_part}")
    if len(data) > limit:
        lines.append(f"... {len(data) - limit} more bytes")
    return "\n".join(lines)


def format_body(body, content_type=""):
    if not body:
        return "empty", ""
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return "binary", hex_dump(body)
    if "json" in content_type or text.lstrip()[:1] in ("{", "["):
        try:
            return "json", json.dumps(json.loads(text), indent=2, ensure_ascii=False)
        except ValueError:
            pass
    if content_type == "application/x-www-form-urlencoded":
        fields = parse_qsl(text, keep_blank_values=True)
        if fields:
            return "form", "\n".join(f"{name} = {value}" for name, value in fields)
    if not _printable(text):
        return "binary", hex_dump(body)
    return "text", text

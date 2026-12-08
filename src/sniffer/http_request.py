HTTP_METHODS = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE"]


def starts_http_request(payload):
    method = payload.split(b" ", 1)[0]
    return method.decode("latin-1") in HTTP_METHODS


def request_is_complete(raw):
    head, separator, body = raw.partition(b"\r\n\r\n")
    if not separator:
        return False
    for line in head.split(b"\r\n"):
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            return len(body) >= int(value)
    return True


class HttpRequest:
    def __init__(self, timestamp, src, sport, dst, dport, raw):
        self.timestamp = timestamp
        self.src = src
        self.sport = sport
        self.dst = dst
        self.dport = dport
        self.size = len(raw)
        head, _, self.body = raw.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        self.method = parts[0]
        self.path = parts[1] if len(parts) > 1 else ""
        self.version = parts[2] if len(parts) > 2 else ""
        self.headers = {}
        for line in lines[1:]:
            name, _, value = line.partition(":")
            self.headers[name.strip()] = value.strip()
        host = self.header("Host")
        self.url = f"http://{host}{self.path}" if host else self.path

    def header(self, name):
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return ""

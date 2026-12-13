"""Detection, completeness check and parsing of HTTP requests."""

HTTP_METHODS = [
    "GET", "POST", "PUT", "DELETE", "HEAD",
    "OPTIONS", "PATCH", "CONNECT", "TRACE",
]


def starts_http_request(payload):
    """Check whether a TCP payload is the start of an HTTP request.

    Args:
        payload: The TCP payload as bytes.

    Returns:
        True if the first word of the payload is a known HTTP method.
    """
    method = payload.split(b" ", 1)[0]
    return method.decode("latin-1") in HTTP_METHODS


def request_is_complete(raw):
    """Check whether all the bytes of an HTTP request have arrived.

    A request is complete once its headers end with an empty line and
    its body is as long as the Content-Length header says, if present.

    Args:
        raw: The request bytes received so far.

    Returns:
        True if the request is complete, False otherwise.
    """
    head, separator, body = raw.partition(b"\r\n\r\n")
    if not separator:
        return False
    for line in head.split(b"\r\n"):
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            return len(body) >= int(value)
    return True


class HttpRequest:
    """An HTTP request with its network metadata and parsed fields.

    Attributes:
        timestamp: Capture time of the first packet, in epoch seconds.
        src, sport: Source IP address and port.
        dst, dport: Destination IP address and port.
        size: Length of the raw request in bytes.
        method, path, version: The parts of the request line.
        headers: Dict that maps each header name to its value.
        body: The payload bytes that follow the headers.
        url: Full URL built from the Host header and the path.
    """

    def __init__(self, timestamp, src, sport, dst, dport, raw):
        """Parse a raw request and store it with its metadata.

        Args:
            timestamp: Capture time of the first packet.
            src: Source IP address.
            sport: Source TCP port.
            dst: Destination IP address.
            dport: Destination TCP port.
            raw: The request bytes: request line, headers and body.
        """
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
        """Return the value of a header, ignoring the case of its name.

        Args:
            name: The header name, for example "Content-Type".

        Returns:
            The header value, or an empty string if it is missing.
        """
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return ""

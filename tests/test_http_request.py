"""Tests for HTTP request detection, completeness and parsing."""

from sniffer.http_request import (
    HttpRequest,
    request_is_complete,
    starts_http_request,
)

RAW = (
    b"POST /login HTTP/1.1\r\n"
    b"Host: example.com\r\n"
    b"Sec-Fetch-Mode: cors\r\n"
    b"Content-Length: 5\r\n"
    b"\r\n"
    b"hello"
)


def test_detects_http_requests():
    """Only payloads that start with an HTTP method are requests."""
    assert starts_http_request(b"GET / HTTP/1.1\r\n")
    assert starts_http_request(b"DELETE /item HTTP/1.1\r\n")
    assert not starts_http_request(b"HTTP/1.1 200 OK\r\n")
    assert not starts_http_request(b"\x16\x03\x01")


def test_request_is_complete():
    """A request is complete only with all headers and the whole body."""
    assert request_is_complete(RAW)
    assert not request_is_complete(RAW[:-1])
    assert not request_is_complete(b"GET / HTTP/1.1\r\nHost: a")


def test_inspection():
    """All the fields of a request are parsed correctly."""
    request = HttpRequest(1.0, "10.0.0.2", 50000, "1.2.3.4", 80, RAW)
    assert request.method == "POST"
    assert request.url == "http://example.com/login"
    assert request.version == "HTTP/1.1"
    assert request.headers["Content-Length"] == "5"
    assert request.header("sec-fetch-mode") == "cors"
    assert request.body == b"hello"
    assert request.size == len(RAW)

"""Tests for filtering the stored HTTP requests."""

from sniffer.http_request import HttpRequest
from sniffer.request_store import RequestStore

GET = HttpRequest(
    0, "10.0.0.1", 50000, "8.8.8.8", 80, b"GET / HTTP/1.1\r\n\r\n"
)
POST = HttpRequest(
    0, "10.0.0.1", 50000, "1.1.1.1", 80, b"POST / HTTP/1.1\r\n\r\n"
)
DELETE = HttpRequest(
    0, "10.0.0.9", 50000, "8.8.8.8", 80, b"DELETE / HTTP/1.1\r\n\r\n"
)

store = RequestStore()
store.add(GET)
store.add(POST)
store.add(DELETE)


def test_no_filter():
    """With no filter every request is returned, in order."""
    assert store.matching([], "", "") == [GET, POST, DELETE]


def test_filter_by_method():
    """The method filter accepts one or more methods."""
    assert store.matching(["POST"], "", "") == [POST]
    assert store.matching(["GET", "DELETE"], "", "") == [GET, DELETE]


def test_filter_by_ip():
    """The source and destination IP filters work on their own."""
    assert store.matching([], "10.0.0.1", "") == [GET, POST]
    assert store.matching([], "", "8.8.8.8") == [GET, DELETE]


def test_filters_together():
    """All the filters must match at the same time."""
    assert store.matching(["DELETE"], "10.0.0.9", "8.8.8.8") == [DELETE]
    assert store.matching(["PUT"], "", "") == []

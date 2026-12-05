import ipaddress
import re

from http_reassembler import HTTP_METHODS

KNOWN_METHODS = frozenset(method.strip().decode("ascii") for method in HTTP_METHODS)


def _tokens(text):
    return [token for token in re.split(r"[,\s]+", text.strip()) if token]


def parse_methods(text):
    methods = frozenset(token.upper() for token in _tokens(text))
    unknown = sorted(methods - KNOWN_METHODS)
    if unknown:
        raise ValueError(f"unknown method {', '.join(unknown)}")
    return methods


def parse_networks(text):
    networks = []
    for token in _tokens(text):
        try:
            networks.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            raise ValueError(f"'{token}' is not an IP address or subnet") from None
    return tuple(networks)


def _in_any(ip, networks):
    address = ipaddress.ip_address(ip)
    return any(address in network for network in networks)


class RequestFilter:
    def __init__(self, methods=frozenset(), sources=(), destinations=()):
        self.methods = methods
        self.sources = sources
        self.destinations = destinations

    def __eq__(self, other):
        if not isinstance(other, RequestFilter):
            return NotImplemented
        return (
            (self.methods, self.sources, self.destinations)
            == (other.methods, other.sources, other.destinations)
        )

    def is_active(self):
        return bool(self.methods or self.sources or self.destinations)

    def matches(self, method, src, dst):
        if self.methods and method not in self.methods:
            return False
        if self.sources and not _in_any(src, self.sources):
            return False
        if self.destinations and not _in_any(dst, self.destinations):
            return False
        return True

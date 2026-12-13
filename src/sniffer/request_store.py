"""Storage and filtering of the captured HTTP requests."""


def matches(request, methods, src, dst):
    """Check whether a request passes the filters.

    An empty filter accepts every request.

    Args:
        request: The HttpRequest to check.
        methods: List of accepted HTTP methods, for example ["GET"].
        src: Required source IP address, or "" for any.
        dst: Required destination IP address, or "" for any.

    Returns:
        True if the request passes all the filters.
    """
    if methods and request.method not in methods:
        return False
    if src and request.src != src:
        return False
    if dst and request.dst != dst:
        return False
    return True


class RequestStore:
    """Keep every captured HTTP request, in arrival order."""

    def __init__(self):
        """Create an empty store."""
        self.requests = []

    def add(self, request):
        """Add a request at the end of the store.

        Args:
            request: The HttpRequest to add.
        """
        self.requests.append(request)

    def matching(self, methods, src, dst):
        """Return the stored requests that pass the filters.

        Args:
            methods: List of accepted HTTP methods, empty for any.
            src: Required source IP address, or "" for any.
            dst: Required destination IP address, or "" for any.

        Returns:
            A list of the matching requests, in arrival order.
        """
        return [
            request for request in self.requests
            if matches(request, methods, src, dst)
        ]

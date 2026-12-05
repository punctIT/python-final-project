from request_filter import RequestFilter


class RequestStore:
    def __init__(self):
        self._requests = []
        self.filter = RequestFilter()

    def __len__(self):
        return len(self._requests)

    def set_filter(self, new_filter):
        if new_filter == self.filter:
            return False
        self.filter = new_filter
        return True

    def add(self, request):
        self._requests.append(request)
        return self._matches(request)

    def matching(self):
        return [request for request in self._requests if self._matches(request)]

    def _matches(self, request):
        _timestamp, _direction, src, _sport, dst, _dport, request_line = request[:7]
        method = request_line.split(" ", 1)[0]
        return self.filter.matches(method, src, dst)

def matches(request, methods, src, dst):
    if methods and request.method not in methods:
        return False
    if src and request.src != src:
        return False
    if dst and request.dst != dst:
        return False
    return True


class RequestStore:
    def __init__(self):
        self.requests = []

    def add(self, request):
        self.requests.append(request)

    def matching(self, methods, src, dst):
        return [request for request in self.requests if matches(request, methods, src, dst)]

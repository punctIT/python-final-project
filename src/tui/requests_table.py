from datetime import datetime

from textual.widgets import DataTable

COLUMNS = (
    "Time",
    "Direction",
    "Source IP",
    "Source port",
    "Destination IP",
    "Destination port",
    "Request",
    "Sequence",
    "Ack",
    "Flags",
    "Request bytes",
)


def row_cells(request):
    (timestamp, direction, src, sport, dst, dport, request_line,
     seq, ack, flags, size, _raw, complete) = request
    return (
        datetime.fromtimestamp(timestamp).strftime("%H:%M:%S.%f")[:-3],
        direction,
        src,
        str(sport),
        dst,
        str(dport),
        request_line,
        str(seq),
        str(ack),
        "|".join(flags),
        str(size) if complete else f"{size} (incomplete)",
    )


class RequestsTable(DataTable):
    BINDINGS = [("enter", "select_cursor", "Details")]

    def __init__(self):
        super().__init__(cursor_type="row")
        self._requests = {}

    def on_mount(self) -> None:
        self.add_columns(*COLUMNS)

    def add_request(self, request) -> None:
        row_key = self.add_row(*row_cells(request))
        self._requests[row_key] = request

    def set_requests(self, requests) -> None:
        self.clear()
        self._requests.clear()
        for request in requests:
            self.add_request(request)

    def request_at(self, row_key):
        return self._requests.get(row_key)

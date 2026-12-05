from datetime import datetime
from queue import Empty, Queue

from textual.app import App, ComposeResult
from textual.containers import Horizontal
from textual.widgets import DataTable, Footer, Header, Input, Static

from request_filter import RequestFilter, parse_methods, parse_networks
from request_store import RequestStore

FILTER_FIELDS = (
    ("method-filter", "Method", parse_methods),
    ("src-filter", "Source IP", parse_networks),
    ("dst-filter", "Destination IP", parse_networks),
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


class TUI(App[None]):
    TITLE = "HTTP Packet Monitor"
    SUB_TITLE = "Live HTTP requests on all TCP ports"
    AUTO_FOCUS = "#http-table"
    BINDINGS = [
        ("q", "quit", "Quit"),
        ("f", "focus_filters", "Filter"),
        ("x", "clear_filters", "Clear filters"),
        ("escape", "focus_table", "Back to table"),
    ]
    CSS = """
    #filters {
        height: auto;
    }
    #filters Input {
        width: 1fr;
    }
    #filters Input.bad {
        border: tall $error;
    }
    DataTable {
        height: 1fr;
    }
    #status {
        height: auto;
        padding: 0 1;
        color: $text-muted;
    }
    """

    def __init__(self, http_packets: Queue, processor=None):
        super().__init__()
        self.http_packets = http_packets
        self.processor = processor
        self.store = RequestStore()
        self._filter_error = None
        self._status_text = ""

    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal(id="filters"):
            yield Input(placeholder="Method, e.g. GET,POST", id="method-filter")
            yield Input(
                placeholder="Source IP or subnet, e.g. 10.0.0.5, 192.168.1.0/24",
                id="src-filter",
            )
            yield Input(placeholder="Destination IP or subnet", id="dst-filter")
        yield Static("Waiting for HTTP requests...", id="status")
        yield DataTable(id="http-table")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#http-table", DataTable)
        table.add_columns(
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
        self.set_interval(0.1, self._drain_packets)

    def on_input_changed(self, event: Input.Changed) -> None:
        self._apply_filters()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.action_focus_table()

    def action_focus_filters(self) -> None:
        self.query_one("#method-filter", Input).focus()

    def action_focus_table(self) -> None:
        self.query_one("#http-table", DataTable).focus()

    def action_clear_filters(self) -> None:
        for input_id, _label, _parse in FILTER_FIELDS:
            self.query_one(f"#{input_id}", Input).value = ""

    def _apply_filters(self) -> None:
        parsed, errors = [], []
        for input_id, label, parse in FILTER_FIELDS:
            field = self.query_one(f"#{input_id}", Input)
            try:
                parsed.append(parse(field.value))
                field.remove_class("bad")
            except ValueError as error:
                errors.append(f"{label}: {error}")
                field.add_class("bad")
        self._filter_error = "; ".join(errors) or None
        if not errors and self.store.set_filter(RequestFilter(*parsed)):
            self._rebuild_table()
        self._update_status()

    def _rebuild_table(self) -> None:
        table = self.query_one("#http-table", DataTable)
        table.clear()
        for request in self.store.matching():
            table.add_row(*row_cells(request))

    def _drain_packets(self) -> None:
        table = self.query_one("#http-table", DataTable)
        while True:
            try:
                request = self.http_packets.get_nowait()
            except Empty:
                break
            if self.store.add(request):
                table.add_row(*row_cells(request))
        self._update_status()

    def _update_status(self) -> None:
        total = len(self.store)
        if not total:
            text = "Waiting for HTTP requests..."
        elif self.store.filter.is_active():
            shown = self.query_one("#http-table", DataTable).row_count
            text = f"Showing {shown} of {total} HTTP request(s)"
        else:
            text = f"Captured {total} HTTP request(s)"
        if self._filter_error:
            text += f" | Filter not applied: {self._filter_error}"
        if self.processor is not None and self.processor.error_count:
            text += (
                f" | {self.processor.error_count} packet(s) skipped"
                f" (last error: {self.processor.last_error})"
            )
        if text != self._status_text:
            self._status_text = text
            self.query_one("#status", Static).update(text)

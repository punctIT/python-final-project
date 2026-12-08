from datetime import datetime

from rich.text import Text
from textual.containers import Horizontal
from textual.screen import Screen
from textual.widgets import DataTable, Footer, Header, Input, Static

from sniffer.request_store import RequestStore, matches

from .details_screen import DetailsScreen


class RequestsScreen(Screen):
    CSS_PATH = "requests_screen.tcss"
    AUTO_FOCUS = "DataTable"
    BINDINGS = [
        ("f", "focus_filters", "Filter"),
        ("escape", "focus_table", "Back to table"),
    ]

    def __init__(self, capture_engine=None):
        super().__init__()
        self.capture_engine = capture_engine
        self.store = RequestStore()
        self.rows = {}
        self.methods = []
        self.src = ""
        self.dst = ""

    def compose(self):
        yield Header()
        with Horizontal(id="filters"):
            yield Input(placeholder="Method, e.g. GET,POST", id="method")
            yield Input(placeholder="Source IP", id="src")
            yield Input(placeholder="Destination IP", id="dst")
        yield Static(id="status")
        yield DataTable(cursor_type="row")
        yield Footer()

    def on_mount(self):
        self.query_one(DataTable).add_columns("Time", "Method", "URL", "Source IP", "Destination IP")

    def add_request(self, request):
        self.store.add(request)
        if matches(request, self.methods, self.src, self.dst):
            self.show_row(request)

    def show_row(self, request):
        row_key = self.query_one(DataTable).add_row(
            datetime.fromtimestamp(request.timestamp).strftime("%H:%M:%S"),
            Text(request.method),
            Text(request.url),
            request.src,
            request.dst,
        )
        self.rows[row_key] = request

    def update_status(self):
        status = self.query_one("#status", Static)
        error = self.capture_engine.error if self.capture_engine else None
        shown = self.query_one(DataTable).row_count
        status.set_class(error is not None, "error")
        status.update(error or f"{shown} of {len(self.store.requests)} HTTP requests shown")

    def on_input_changed(self, event):
        methods = self.query_one("#method", Input).value.split(",")
        self.methods = [method.strip().upper() for method in methods if method.strip()]
        self.src = self.query_one("#src", Input).value.strip()
        self.dst = self.query_one("#dst", Input).value.strip()
        self.query_one(DataTable).clear()
        self.rows.clear()
        for request in self.store.matching(self.methods, self.src, self.dst):
            self.show_row(request)
        self.update_status()

    def on_data_table_row_selected(self, event):
        self.app.push_screen(DetailsScreen(self.rows[event.row_key]))

    def action_focus_filters(self):
        self.query_one("#method", Input).focus()

    def action_focus_table(self):
        self.query_one(DataTable).focus()

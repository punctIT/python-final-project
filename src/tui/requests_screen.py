"""Screen with the live table of HTTP requests and its filters."""

from datetime import datetime

from rich.text import Text
from textual.containers import Horizontal
from textual.screen import Screen
from textual.widgets import DataTable, Footer, Header, Input, Static

from sniffer.request_store import RequestStore, matches

from .details_screen import DetailsScreen


class RequestsScreen(Screen):
    """Show the captured requests in a table that can be filtered.

    The filters are the HTTP method, the source IP and the destination IP.
    Selecting a row opens the details of that request.
    """

    CSS_PATH = "requests_screen.tcss"
    AUTO_FOCUS = "DataTable"
    BINDINGS = [
        ("f", "focus_filters", "Filter"),
        ("escape", "focus_table", "Back to table"),
    ]

    def __init__(self, capture_engine=None):
        """Create the screen with an empty store and no filters.

        Args:
            capture_engine: The CaptureEngine, used to show capture errors.
        """
        super().__init__()
        self.capture_engine = capture_engine
        self.store = RequestStore()
        self.rows = {}
        self.methods = []
        self.src = ""
        self.dst = ""

    def compose(self):
        """Build the filter inputs, the status line and the table.

        Yields:
            The widgets of the screen.
        """
        yield Header()
        with Horizontal(id="filters"):
            yield Input(placeholder="Method, e.g. GET,POST", id="method")
            yield Input(placeholder="Source IP", id="src")
            yield Input(placeholder="Destination IP", id="dst")
        yield Static(id="status")
        yield DataTable(cursor_type="row")
        yield Footer()

    def on_mount(self):
        """Add the columns of the table.

        The URL is the last column, so a long URL never pushes the other
        columns out of the screen.
        """
        self.query_one(DataTable).add_columns(
            ("#", "number"), "Time", "Method", "Source IP", "Destination IP",
            "URL"
        )

    def add_request(self, request):
        """Store a new request and show it if it passes the filters.

        The row is added at the bottom, show_newest_first moves it up.

        Args:
            request: The HttpRequest to add.
        """
        self.store.add(request)
        if matches(request, self.methods, self.src, self.dst):
            self.show_row(request)

    def show_requests(self):
        """Fill the table again with the requests that pass the filters."""
        self.query_one(DataTable).clear()
        self.rows.clear()
        for request in self.store.matching(self.methods, self.src, self.dst):
            self.show_row(request)
        self.show_newest_first()

    def show_newest_first(self):
        """Sort the table so the newest request is on the first row.

        A cursor on the first row stays there, so it follows the newest
        request. Anywhere else, the cursor stays on the same request.
        """
        table = self.query_one(DataTable)
        if table.row_count == 0:
            return
        row_key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key
        table.sort("number", reverse=True)
        if table.cursor_row > 0:
            table.move_cursor(row=table.get_row_index(row_key), animate=False)

    def show_row(self, request):
        """Add a request as a new row at the bottom of the table.

        The rows are numbered in arrival order, starting from 1.

        Args:
            request: The HttpRequest to show.
        """
        table = self.query_one(DataTable)
        row_key = table.add_row(
            table.row_count + 1,
            datetime.fromtimestamp(request.timestamp).strftime("%H:%M:%S"),
            Text(request.method),
            request.src,
            request.dst,
            Text(request.url),
        )
        self.rows[row_key] = request

    def update_status(self):
        """Show the capture error, or how many requests are shown."""
        status = self.query_one("#status", Static)
        error = self.capture_engine.error if self.capture_engine else None
        shown = self.query_one(DataTable).row_count
        total = len(self.store.requests)
        status.set_class(error is not None, "error")
        status.update(error or f"{shown} of {total} HTTP requests shown")

    def on_input_changed(self, event):
        """Read the filters again and rebuild the table.

        Args:
            event: The Input.Changed event of any of the filter inputs.
        """
        methods = self.query_one("#method", Input).value.split(",")
        self.methods = [
            method.strip().upper() for method in methods if method.strip()
        ]
        self.src = self.query_one("#src", Input).value.strip()
        self.dst = self.query_one("#dst", Input).value.strip()
        self.show_requests()
        self.update_status()

    def on_data_table_row_selected(self, event):
        """Open the details screen of the selected request.

        Args:
            event: The DataTable.RowSelected event with the row key.
        """
        self.app.push_screen(DetailsScreen(self.rows[event.row_key]))

    def action_focus_filters(self):
        """Move the focus to the method filter."""
        self.query_one("#method", Input).focus()

    def action_focus_table(self):
        """Move the focus back to the table."""
        self.query_one(DataTable).focus()

from textual.app import ComposeResult
from textual.screen import Screen
from textual.widgets import DataTable, Footer, Header, Input, Static

from .details_screen import DetailsScreen
from .filter_bar import FilterBar
from .requests_table import RequestsTable


class RequestsScreen(Screen):
    CSS_PATH = "requests_screen.tcss"
    AUTO_FOCUS = "RequestsTable"
    BINDINGS = [
        ("f", "focus_filters", "Filter"),
        ("x", "clear_filters", "Clear filters"),
        ("escape", "focus_table", "Back to table"),
    ]

    def __init__(self, store, processor=None):
        super().__init__()
        self.store = store
        self.processor = processor
        self._filter_error = None
        self._status_text = ""

    def compose(self) -> ComposeResult:
        yield Header()
        yield FilterBar()
        yield Static("Waiting for HTTP requests...", id="status")
        yield RequestsTable()
        yield Footer()

    def show_new_requests(self, requests) -> None:
        table = self.query_one(RequestsTable)
        for request in requests:
            table.add_request(request)
        self._update_status()

    def on_filter_bar_changed(self, event: FilterBar.Changed) -> None:
        self._filter_error = event.error
        if event.request_filter is not None and self.store.set_filter(event.request_filter):
            self.query_one(RequestsTable).set_requests(self.store.matching())
        self._update_status()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.action_focus_table()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        request = self.query_one(RequestsTable).request_at(event.row_key)
        if request is not None:
            self.app.push_screen(DetailsScreen(request))

    def action_focus_filters(self) -> None:
        self.query_one(FilterBar).focus_filters()

    def action_focus_table(self) -> None:
        self.query_one(RequestsTable).focus()

    def action_clear_filters(self) -> None:
        self.query_one(FilterBar).clear_filters()

    def _update_status(self) -> None:
        total = len(self.store)
        if not total:
            text = "Waiting for HTTP requests..."
        elif self.store.filter.is_active():
            shown = self.query_one(RequestsTable).row_count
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

from textual.app import ComposeResult
from textual.containers import Horizontal
from textual.message import Message
from textual.widgets import Input

from request_filter import RequestFilter, parse_methods, parse_networks

FIELDS = (
    ("method-filter", "Method", "Method, e.g. GET,POST", parse_methods),
    ("src-filter", "Source IP", "Source IP or subnet, e.g. 10.0.0.5, 192.168.1.0/24", parse_networks),
    ("dst-filter", "Destination IP", "Destination IP or subnet", parse_networks),
)


class FilterBar(Horizontal):
    class Changed(Message):
        def __init__(self, request_filter, error):
            super().__init__()
            self.request_filter = request_filter
            self.error = error

    def compose(self) -> ComposeResult:
        for input_id, _label, placeholder, _parse in FIELDS:
            yield Input(placeholder=placeholder, id=input_id)

    def focus_filters(self) -> None:
        self.query_one(Input).focus()

    def clear_filters(self) -> None:
        for field in self.query(Input):
            field.value = ""

    def on_input_changed(self, event: Input.Changed) -> None:
        event.stop()
        parsed, errors = [], []
        for input_id, label, _placeholder, parse in FIELDS:
            field = self.query_one(f"#{input_id}", Input)
            try:
                parsed.append(parse(field.value))
                field.remove_class("bad")
            except ValueError as error:
                errors.append(f"{label}: {error}")
                field.add_class("bad")
        if errors:
            self.post_message(self.Changed(None, "; ".join(errors)))
        else:
            self.post_message(self.Changed(RequestFilter(*parsed), None))

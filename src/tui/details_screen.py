from datetime import datetime

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.screen import Screen
from textual.widgets import Collapsible, Footer, Header, Label, Static

from http_parser import format_body, parse_request

TEXT_LIMIT = 20000


def limited(text):
    if len(text) <= TEXT_LIMIT:
        return text
    return f"{text[:TEXT_LIMIT]}\n... {len(text) - TEXT_LIMIT} more characters"


def section(title):
    return Label(title, classes="section-title")


def fields(rows):
    for name, value in rows:
        yield Horizontal(
            Label(name, classes="field-name"),
            Static(Text(str(value)), classes="field-value"),
            classes="field",
        )


class DetailsScreen(Screen):
    CSS_PATH = "details_screen.tcss"
    TITLE = "Request details"
    BINDINGS = [
        ("escape", "app.pop_screen", "Back"),
        ("r", "toggle_raw", "Raw request"),
    ]

    def __init__(self, request):
        super().__init__()
        self.request = request
        self.parsed = parse_request(request[11])
        self.sub_title = request[6]

    def compose(self) -> ComposeResult:
        (timestamp, direction, src, sport, dst, dport, _request_line,
         seq, ack, flags, size, raw, complete) = self.request
        parsed = self.parsed
        head_end = raw.find(b"\r\n\r\n")
        header_bytes = head_end + 4 if head_end >= 0 else len(raw)
        yield Header()
        with VerticalScroll(id="details"):
            yield section("Overview")
            yield from fields([
                ("Captured at", datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]),
                ("Direction", direction),
                ("Source", f"{src}:{sport}"),
                ("Destination", f"{dst}:{dport}"),
                ("Status", "complete" if complete else "incomplete (not all packets were captured)"),
                ("Request size", f"{size} bytes ({header_bytes} header, {size - header_bytes} body)"),
            ])
            yield section("Request")
            yield from fields([
                ("Method", parsed.method),
                ("URL", parsed.url()),
                ("Path", parsed.path()),
                ("HTTP version", parsed.version),
                ("Mode", parsed.mode()),
                ("Connection", parsed.connection()),
                ("Body encoding", parsed.body_encoding()),
                ("Content type", parsed.content_type() or "not sent"),
            ])
            yield section("TCP (first segment)")
            yield from fields([
                ("Sequence", seq),
                ("Ack", ack),
                ("Flags", "|".join(flags)),
            ])
            yield section(f"Headers ({len(parsed.headers)})")
            if parsed.headers:
                yield from fields(parsed.headers)
            else:
                yield Static("No headers", classes="empty")
            params = parsed.query_params()
            if params:
                yield section(f"Query parameters ({len(params)})")
                yield from fields(params)
            kind, body_text = format_body(parsed.body, parsed.content_type())
            yield section(f"Payload ({kind}, {len(parsed.body)} bytes)")
            if parsed.body_truncated:
                yield Static("The payload is incomplete: part of it was not captured.", classes="note")
            if body_text:
                yield Static(Text(limited(body_text)), classes="payload")
            else:
                yield Static("No payload", classes="empty")
            with Collapsible(title="Raw request", id="raw"):
                yield Static(Text(limited(raw.decode("latin-1"))), classes="payload")
        yield Footer()

    def action_toggle_raw(self) -> None:
        raw = self.query_one("#raw", Collapsible)
        raw.collapsed = not raw.collapsed
        if not raw.collapsed:
            self.query_one("#details", VerticalScroll).scroll_to_widget(raw)

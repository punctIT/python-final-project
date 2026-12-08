from datetime import datetime

from rich.text import Text
from textual.containers import VerticalScroll
from textual.screen import Screen
from textual.widgets import Footer, Header, Static


class DetailsScreen(Screen):
    CSS_PATH = "details_screen.tcss"
    BINDINGS = [("escape", "app.pop_screen", "Back")]

    def __init__(self, request):
        super().__init__()
        self.request = request

    def compose(self):
        request = self.request
        info = [
            ("Time", datetime.fromtimestamp(request.timestamp).strftime("%Y-%m-%d %H:%M:%S")),
            ("Source", f"{request.src}:{request.sport}"),
            ("Destination", f"{request.dst}:{request.dport}"),
            ("Method", request.method),
            ("URL", request.url),
            ("HTTP version", request.version),
            ("Mode", request.header("Sec-Fetch-Mode") or "-"),
            ("Size", f"{request.size} bytes"),
        ]
        headers = [f"{name}: {value}" for name, value in request.headers.items()]
        payload = request.body.decode("utf-8", errors="replace") or "(empty)"
        yield Header()
        with VerticalScroll():
            yield Static("Request", classes="title")
            yield Static(Text("\n".join(f"{name:<14}{value}" for name, value in info)))
            yield Static("Headers", classes="title")
            yield Static(Text("\n".join(headers)))
            yield Static("Payload", classes="title")
            yield Static(Text(payload))
        yield Footer()

from textual.app import App

from .requests_screen import RequestsScreen


class TUI(App):
    TITLE = "HTTP Packet Monitor"
    BINDINGS = [("q", "quit", "Quit")]

    def __init__(self, http_packets, capture_engine=None):
        super().__init__()
        self.http_packets = http_packets
        self.capture_engine = capture_engine
        self.requests_screen = None

    async def on_mount(self):
        self.requests_screen = RequestsScreen(self.capture_engine)
        await self.push_screen(self.requests_screen)
        self.set_interval(0.1, self.read_new_requests)

    def read_new_requests(self):
        if not self.is_running:
            return
        while not self.http_packets.empty():
            self.requests_screen.add_request(self.http_packets.get())
        self.requests_screen.update_status()

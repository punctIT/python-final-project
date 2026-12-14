"""Main Textual application of the sniffer."""

from textual.app import App

from .requests_screen import RequestsScreen


class TUI(App):
    """Terminal app that shows the HTTP requests as they are captured."""

    TITLE = "HTTP Packet Monitor"
    BINDINGS = [("q", "quit", "Quit")]

    def __init__(self, http_packets, capture_engine=None):
        """Create the app.

        Args:
            http_packets: Queue from which new HttpRequest objects are read.
            capture_engine: The CaptureEngine, used to show capture errors.
        """
        super().__init__()
        self.http_packets = http_packets
        self.capture_engine = capture_engine
        self.requests_screen = None

    async def on_mount(self):
        """Show the requests screen and start reading the queue."""
        self.requests_screen = RequestsScreen(self.capture_engine)
        await self.push_screen(self.requests_screen)
        self.set_interval(0.1, self.read_new_requests)

    def read_new_requests(self):
        """Move the new requests from the queue to the requests screen."""
        if not self.is_running:
            return
        new_requests = not self.http_packets.empty()
        while not self.http_packets.empty():
            self.requests_screen.add_request(self.http_packets.get())
        if new_requests:
            self.requests_screen.show_newest_first()
        self.requests_screen.update_status()

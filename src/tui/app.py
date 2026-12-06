from queue import Empty, Queue

from textual.app import App

from request_store import RequestStore

from .requests_screen import RequestsScreen


class TUI(App[None]):
    TITLE = "HTTP Packet Monitor"
    SUB_TITLE = "Live HTTP requests on all TCP ports"
    BINDINGS = [("q", "quit", "Quit")]

    def __init__(self, http_packets: Queue, processor=None):
        super().__init__()
        self.http_packets = http_packets
        self.processor = processor
        self.store = RequestStore()
        self.requests_screen = None

    async def on_mount(self) -> None:
        self.requests_screen = RequestsScreen(self.store, self.processor)
        await self.push_screen(self.requests_screen)
        self.set_interval(0.1, self._drain_packets)

    def _drain_packets(self) -> None:
        added = []
        while True:
            try:
                request = self.http_packets.get_nowait()
            except Empty:
                break
            if self.store.add(request):
                added.append(request)
        self.requests_screen.show_new_requests(added)

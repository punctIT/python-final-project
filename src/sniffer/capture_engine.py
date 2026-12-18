"""Raw capture of the IPv4 packets that pass through the local interface."""

import socket as sk
import time

RECEIVE_BUFFER_SIZE = 64 * 1024 * 1024
MAX_PACKET_SIZE = 65535


class CaptureEngine:
    """Read raw IPv4 packets from a socket and put them in a queue.

    Each packet is stored as a (timestamp, data) tuple, where data holds
    the IPv4 header followed by its payload. If the capture fails, the
    reason is kept in the error attribute.
    """

    def __init__(self):
        """Create an engine with no local IP and no queue set yet."""
        self.local_ip = None
        self.queue = None
        self.error = None

    def set_local_ip(self, local_ip) -> CaptureEngine:
        """Set the address of the interface to capture on.

        Args:
            local_ip: IPv4 address of the local network interface.

        Returns:
            The engine itself, so calls can be chained.
        """
        self.local_ip = local_ip
        return self

    def set_queue(self, queue) -> CaptureEngine:
        """Set the queue that receives the captured packets.

        Args:
            queue: A queue.Queue that gets (timestamp, data) tuples.

        Returns:
            The engine itself, so calls can be chained.
        """
        self.queue = queue
        return self

    def capture(self):
        """Run the capture and keep any failure in the error attribute.

        This is the target of the capture thread, so it never raises.
        """
        try:
            self.start_capture()
        except PermissionError:
            self.error = "Capture failed: run the program as Administrator"
        except Exception as error:
            self.error = f"Capture failed: {error}"

    def start_capture(self):
        """Open a raw socket that receives all packets and read forever.

        Raises:
            ValueError: If the queue or the local IP has not been set.
            PermissionError: If the program is not run as Administrator.
        """
        if self.queue is None:
            raise ValueError("The packet queue has not been set.")
        if self.local_ip is None:
            raise ValueError("The local IP address has not been set.")
        # Raw socket: gets whole IPv4 packets, headers included.
        s = sk.socket(
            sk.AF_INET,
            sk.SOCK_RAW,
            sk.IPPROTO_IP
        )
        # Big kernel buffer, so no packet is lost when traffic spikes.
        s.setsockopt(
            sk.SOL_SOCKET,
            sk.SO_RCVBUF,
            RECEIVE_BUFFER_SIZE
        )
        # Listen on the network card that has this IP. Port 0: raw
        # sockets have no ports.
        s.bind((self.local_ip, 0))
        # Keep the IPv4 header in the received data.
        s.setsockopt(
            sk.IPPROTO_IP,
            sk.IP_HDRINCL,
            1
        )
        # Ask Windows for a copy of every packet on this card, in and out.
        # The original packets still go on to their programs untouched.
        s.ioctl(
            sk.SIO_RCVALL,
            sk.RCVALL_ON
        )
        try:
            while True:
                # Wait for the next packet and queue it with the capture time.
                data, _ = s.recvfrom(MAX_PACKET_SIZE)
                self.queue.put((time.time(), data))
        finally:
            # Stop the copies when the capture ends.
            s.ioctl(
                sk.SIO_RCVALL,
                sk.RCVALL_OFF
            )

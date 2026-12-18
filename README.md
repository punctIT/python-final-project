# HTTP Packet Sniffer

![Python 3.14](https://img.shields.io/badge/python-3.14-3776AB?logo=python&logoColor=white)
![Windows](https://img.shields.io/badge/platform-Windows-0078D6)
![Textual](https://img.shields.io/badge/UI-Textual-5A4FCF)
![pytest](https://img.shields.io/badge/tests-pytest-0A9EDC?logo=pytest&logoColor=white)

A real-time HTTP traffic monitor for Windows, written in Python. It captures
raw IPv4 packets straight from the network card, decodes the IPv4 and TCP
headers by hand with `ctypes`, puts back together HTTP requests that were
split across several TCP segments, and shows them live in a terminal UI.

It uses no packet-capture library (no Scapy, no Npcap). The capture is done
with a plain Python raw socket.

![Live table of captured HTTP requests](assets/requests.svg)

## Features

- **Raw packet capture.** A raw socket with `SIO_RCVALL` gets a copy of
  every IPv4 packet that goes in or out through the network card. The
  original traffic is never blocked or changed.
- **Header decoding with `ctypes`.** The IPv4 and TCP headers are
  `ctypes.Structure` classes, read straight from the packet bytes, with byte
  order fixed by `ntohs`.
- **TCP reassembly.** A request split across segments is rebuilt from its
  connection (source IP and port, destination IP and port). It is complete
  once its headers end and its body reaches `Content-Length`.
- **Live view.** New requests appear at the top within 100 ms. Rows are
  added one by one instead of redrawing the table, so an update takes about
  35 ms with 20,000 requests on screen (a full redraw took about 6 s).
- **Filters.** By HTTP method (one or more), source IP and destination IP.
  The table updates as you type.
- **Request details.** Time, source and destination with ports, method,
  URL, HTTP version, request mode (`Sec-Fetch-Mode`), size, every header
  and the payload.
- **Robustness.** Broken packets are skipped and capture errors, such as a
  missing Administrator right, are shown in the UI instead of crashing it.

![Details of a POST request](assets/details.svg)

## How it works

The program runs three threads connected by two queues, so the capture never
waits for the parsing or for the screen.

```mermaid
flowchart LR
    NIC["Network card"] -->|"copy of every IPv4 packet"| C["Capture thread<br/>capture_engine.py"]
    C -->|"(timestamp, bytes)"| Q1[("pkts queue")]
    Q1 --> P["Processing thread<br/>packet_processor.py"]
    P -->|"HttpRequest"| Q2[("http_packets queue")]
    Q2 -->|"every 100 ms"| T["Main thread<br/>Textual UI"]
```

1. **Capture.** The raw socket is bound to the interface used for outside
   traffic and given a 64 MiB buffer. Its thread only receives packets and
   puts them in a queue, so it keeps up with bursts of traffic.
2. **Decode.** The IPv4 header gives the protocol and the IP addresses. Only
   TCP (protocol 6) is kept. The TCP header gives the ports and where the
   payload starts.
3. **Reassemble.** A payload that starts with an HTTP method (`GET`, `POST`,
   ...) opens a new request. Later segments of the same connection are
   appended to it. A finished request goes to the UI queue at once. An
   unfinished one is sent anyway after 1 second.
4. **Display.** Every 100 ms the UI moves the new requests from the queue
   into a store and adds the ones that pass the filters to the table.

## Project structure

```
src/
├── main.py                   entry point: starts the threads and the UI
├── sniffer/
│   ├── capture_engine.py     raw socket capture
│   ├── packet_headers.py     IPv4 and TCP headers with ctypes
│   ├── packet_processor.py   TCP filtering and request reassembly
│   ├── http_request.py       HTTP detection, completeness check, parsing
│   └── request_store.py      stored requests and the filters
└── tui/
    ├── app.py                Textual app, reads the request queue
    ├── requests_screen.py    live table and filters (+ .tcss)
    └── details_screen.py     details of one request (+ .tcss)
tests/                        pytest tests and a fake packet builder
```

## Requirements

- Windows 10 or 11 (`SIO_RCVALL` exists only on Windows)
- Python 3.14 or newer
- Administrator rights, which raw sockets need

## Getting started

Open PowerShell **as Administrator**, then:

```powershell
git clone https://github.com/punctIT/python-final-project.git
cd python-final-project
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe src\main.py
```

To see some traffic, send plain HTTP requests from another terminal (or from
Postman):

```powershell
curl.exe -4 http://httpbin.org/get
curl.exe -4 -d "name=demo" http://httpbin.org/post
```

`-4` forces IPv4, since the sniffer reads IPv4 packets only.

### Keys

| Key | Action |
|---|---|
| `Enter` | open the details of the selected request |
| `f` | go to the filters |
| `Esc` | back to the table, or back from the details |
| `q` | quit |

Filters: methods are separated by commas (`get, post` works too). The IP
filters must match exactly. An empty filter lets everything through.

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest
```

The 14 tests build fake packets with the same `ctypes` header structures, so
they need neither Administrator rights nor a network. They cover:

- parsing of the IPv4 and TCP headers, and packets that are too short;
- HTTP detection, the completeness check and the parsed fields;
- requests found on any port, other traffic ignored, a request joined from
  two segments, and an unfinished request sent after the timeout;
- a stress test: 50,000 requests mixed with 50,000 broken packets, where
  every request must come out and the processing thread must stay alive;
- every filter, alone and together.

## Limitations

- Windows only and IPv4 only.
- Plain HTTP only: HTTPS traffic is encrypted, so its requests cannot be
  read.
- Traffic to `localhost` does not pass through the network card, so it is
  not captured.
- Segments are joined in the order they are captured. TCP sequence numbers
  are not used, so retransmitted or reordered segments are not handled.

## Author

Ivaniciuc Teodor-Arsenie. Final project for the Python course at the Faculty
of Computer Science, Alexandru Ioan Cuza University of Iași.

"""Container-local SDK endpoint. The only upstream is the attempt's model socket.

Accept one request per connection. Never forward caller credentials, headers, or
an arbitrary URL. The offline provider returns a bounded, length-delimited JSON
or SSE fixture. The controller outside this container records provider receipts.
"""

from __future__ import annotations

import http.client
import json
import re
import socket
import socketserver
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext, suppress
from pathlib import Path
from typing import BinaryIO

_ROUTES = {b"/v1/chat/completions", b"/v1/responses", b"/v1/messages"}
_INPUT = 4 * 1024**2
_OUTPUT = 8 * 1024**2
_TIMEOUT = 10
_RESPONSE_TIMEOUT = 180
_JSON = "application/json"
_SSE = "text/event-stream"
_FIELDS = {b"content-type", b"content-encoding", b"content-length", b"transfer-encoding", b"expect"}
_TOKEN = re.compile(rb"[!#$%&'*+.^_\x60|~a-zA-Z0-9-]+")


class _Rejected(Exception):
    def __init__(self, status: int = 400):
        self.status = status


def _headers(stream: BinaryIO) -> dict[bytes, bytes]:
    """Bound the header block and reject folding and duplicate framing fields."""
    headers = {}
    remaining = 65536
    while remaining:
        line = stream.readline(remaining)
        remaining -= len(line)
        if line == b"\r\n":
            return headers
        key, colon, value = line[:-2].partition(b":")
        key = key.lower()
        if (
            not line.endswith(b"\r\n")
            or not colon
            or not _TOKEN.fullmatch(key)
            or re.search(rb"[\x00-\x08\x0a-\x1f\x7f]", value)
            or key in headers
        ):
            raise _Rejected
        if key in _FIELDS:
            headers[key] = value.strip(b" \t").lower()
    raise _Rejected(431)


def _chunks(stream: BinaryIO) -> bytes:
    """Support plain chunk framing only. No extensions, trailers or secondary encodings."""
    result = bytearray()
    while True:
        line = stream.readline(32)
        if not re.fullmatch(rb"[0-9a-fA-F]{1,16}\r\n", line):
            raise _Rejected
        size = int(line, 16)
        if len(result) + size > _INPUT:
            raise _Rejected(413)
        chunk = stream.read(size)
        if len(chunk) != size or stream.read(2) != b"\r\n":
            raise _Rejected
        if not size:
            return bytes(result)
        result.extend(chunk)


def _invalid_constant(_: str) -> None:
    raise _Rejected


def _request(stream: BinaryIO) -> tuple[str, bytes]:
    line = stream.readline(4096)
    match = re.fullmatch(rb"([A-Z]+) ([^ \r\n]+) HTTP/1\.[01]\r\n", line)
    if not match:
        raise _Rejected
    if match[1] != b"POST":
        raise _Rejected(405)
    if match[2] not in _ROUTES:
        raise _Rejected(404)
    headers = _headers(stream)
    if b"expect" in headers:
        raise _Rejected(417)
    if headers.get(b"content-encoding", b"identity") != b"identity" or not re.fullmatch(
        rb'application/json(?:[ \t]*;[ \t]*charset[ \t]*=[ \t]*(?:utf-8|"utf-8"))?',
        headers.get(b"content-type", b"application/json"),
    ):
        raise _Rejected(415)
    length = headers.get(b"content-length")
    if b"transfer-encoding" in headers:
        if length is not None or headers[b"transfer-encoding"] != b"chunked":
            raise _Rejected
        body = _chunks(stream)
    elif length is None:
        raise _Rejected(411)
    else:
        if not re.fullmatch(rb"\d{1,16}", length):
            raise _Rejected
        size = int(length)
        if size > _INPUT:
            raise _Rejected(413)
        body = stream.read(size)
        if len(body) != size:
            raise _Rejected
    if not isinstance(json.loads(body.decode("utf-8"), parse_constant=_invalid_constant), dict):
        raise _Rejected
    return match[2].decode("ascii"), body


class _Provider(http.client.HTTPConnection):
    def __init__(self, path: Path):
        super().__init__("localhost", timeout=_TIMEOUT)
        self.path = path
        self.reference: str | None = None
        self.turn_tag: str | None = None
        self.wire = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.wire.settimeout(_TIMEOUT)

    def connect(self) -> None:
        self.wire.connect(str(self.path))
        self.sock = self.wire

    def forward(self, route: str, body: bytes) -> tuple[int, str, bytes]:
        self.putrequest("POST", route, skip_accept_encoding=True)
        self.putheader("Content-Type", _JSON)
        self.putheader("Content-Length", str(len(body)))
        if self.turn_tag is not None:
            self.putheader("X-ProbeBox-Turn", self.turn_tag)
        self.endheaders(body)
        # Private framing: one fixed request per Unix connection, then explicit EOF.
        self.wire.shutdown(socket.SHUT_WR)
        self.wire.settimeout(_RESPONSE_TIMEOUT)
        with self.getresponse() as response:
            headers = response.headers
            sizes = headers.get_all("Content-Length", [])
            mime = headers.get_content_type()
            if (
                headers.defects
                or len(sizes) != 1
                or not re.fullmatch(r"[0-9]{1,16}", sizes[0])
                or int(sizes[0]) > _OUTPUT
                or len(headers.get_all("Content-Type", [])) != 1
                or mime not in (_JSON, _SSE)
                or "Transfer-Encoding" in headers
                or "Content-Encoding" in headers
                or not 200 <= response.status <= 599
            ):
                raise http.client.HTTPException("Invalid provider response")
            data = response.read(int(sizes[0]))
            if len(data) != int(sizes[0]):
                raise http.client.IncompleteRead(data)
            refs = headers.get_all("X-ProbeBox-Receipt", [])
            if len(refs) == 1 and re.fullmatch(r"[0-9a-f]{64}\.[01]", refs[0]):
                self.reference = refs[0]
            return response.status, mime, data


class _Request(socketserver.StreamRequestHandler):
    timeout = _TIMEOUT
    server: _Bridge

    def interrupt(self) -> None:
        # shutdown() alone has no effect before connect(). Close the provider
        # socket first so a handler parsing the last bytes cannot connect later.
        with suppress(OSError):
            self.provider.wire.shutdown(socket.SHUT_RDWR)
        self.provider.wire.close()
        with suppress(OSError):
            self.request.shutdown(socket.SHUT_RDWR)

    def handle(self) -> None:
        self.provider = _Provider(self.server.path)
        try:
            with self.server.session(self):
                outcome = "rejected"
                capture = self.server.capture
                origin = capture.origin() if capture is not None else None
                try:
                    route, body = _request(self.rfile)
                    self.server.forwarding(self)
                    outcome = "failed"
                    if capture is None:
                        code, mime, reply = self.provider.forward(route, body)
                    else:
                        with capture.request(origin, body) as observation:
                            self.provider.turn_tag = observation.tag
                            code, mime, reply = self.provider.forward(route, body)
                            observation.reference = self.provider.reference
                            if code == 200:
                                observation.response = (mime, reply)
                    outcome = "accepted"
                except _Rejected as exc:
                    code, mime, reply = exc.status, _JSON, b'{"error":"invalid_request"}'
                except (ValueError, RecursionError, OSError, http.client.HTTPException):
                    if outcome == "failed":
                        code, mime, reply = 502, _JSON, b'{"error":"provider_unavailable"}'
                    else:
                        code, mime, reply = 400, _JSON, b'{"error":"invalid_request"}'
                finally:
                    self.server.record(outcome)
                # Never reflect upstream headers, reason phrases or raw transport errors.
                status = http.client.responses.get(code, "Response")
                self.wfile.write(
                    (
                        f"HTTP/1.1 {code} {status}\r\nContent-Type: {mime}\r\n"
                        f"Content-Length: {len(reply)}\r\nConnection: close\r\n\r\n"
                    ).encode("ascii")
                )
                self.wfile.write(reply)
        finally:
            self.provider.close()
            self.provider.wire.close()


class _Bridge(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    capture = None

    def __init__(self, path: Path, port: int):
        self.path = path
        self._lock = threading.Lock()
        self._totals = {"accepted": 0, "rejected": 0, "failed": 0}
        self._running: dict[_Request, float] = {}
        self._closing = False
        super().__init__(("127.0.0.1", port), _Request)
        self.port = int(self.server_address[1])

    def handle_error(self, request, client_address) -> None:
        # socketserver otherwise prints stack traces on client disconnect.
        pass

    def record(self, result: str) -> None:
        with self._lock:
            self._totals[result] += 1

    def counters(self) -> dict[str, int]:
        with self._lock:
            return dict(self._totals)

    def forwarding(self, handler: _Request) -> None:
        # The short admission deadline must never truncate a slow model response.
        with self._lock:
            now = time.monotonic()
            if self._closing or now >= self._running[handler]:
                raise _Rejected(408)
            self._running[handler] = now + _RESPONSE_TIMEOUT

    @contextmanager
    def session(self, handler: _Request) -> Iterator[None]:
        with self._lock:
            if self._closing:
                handler.interrupt()
            self._running[handler] = time.monotonic() + _TIMEOUT
        try:
            yield
        finally:
            with self._lock:
                del self._running[handler]

    def service_actions(self) -> None:
        # A total deadline also bounds clients sending one byte before each idle timeout.
        now = time.monotonic()
        with self._lock:
            for handler, deadline in self._running.items():
                if self._closing or now >= deadline:
                    handler.interrupt()

    def stop(self) -> None:
        with self._lock:
            self._closing = True
        self.shutdown()
        self.service_actions()


@contextmanager
def bridge(socket_path: Path = Path("/run/pb.sock"), *, port: int = 4545, capture=None) -> Iterator[_Bridge]:
    """Serve a loopback-only bridge until the context exits. Count one outcome per exchange."""
    with _Bridge(socket_path, port) as server, capture.bind() if capture is not None else nullcontext():
        server.capture = capture
        thread = threading.Thread(target=server.serve_forever, args=(0.05,))
        thread.start()
        try:
            yield server
        finally:
            server.stop()
            thread.join()

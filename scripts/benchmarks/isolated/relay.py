"""Host-side admission to one attempt's journal. The Unix client is untrusted."""

from __future__ import annotations

import json
import os
import re
import socket
import socketserver
import stat
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import BinaryIO

from probebox.receipt_turns import qualified_request
from probebox.request_receipts import MAX_BODY, MAX_RESPONSE, RequestJournal, observation_digest

_HEAD = re.compile(
    rb"POST (/v1/(?:chat/completions|responses|messages)) HTTP/1\.1\r\n"
    rb"Host: localhost\r\nContent-Type: application/json\r\n"
    rb"Content-Length: ([1-9][0-9]{0,6})\r\n\r\n"
)


def _invalid_constant(_: str) -> None:
    raise ValueError


def _request(stream: BinaryIO, *, bind_turns: bool) -> tuple[str, bytes, str | None]:
    # Optional private metadata is confined to the Unix hop. Keep the framing strict.
    lines = b"".join(stream.readline(64) for _ in range(4))
    last = stream.readline(96)
    tag = None
    if bind_turns and (match := re.fullmatch(rb"X-ProbeBox-Turn: ([0-9a-f]{64})\r\n", last)):
        tag = match[1].decode("ascii")
        last = stream.readline(3)
    header = _HEAD.fullmatch(lines + last)
    if not header or (length := int(header[2])) > MAX_BODY:
        raise ValueError
    raw = stream.read(length + 1)
    if len(raw) != length or not isinstance(
        json.loads(raw.decode("utf-8"), parse_constant=_invalid_constant), dict
    ):
        raise ValueError
    return header[1].decode("ascii"), raw, tag


class _Exchange(socketserver.StreamRequestHandler):
    server: _Relay
    timeout = 10

    def handle(self) -> None:
        outcome = "rejected"
        try:
            path, raw, tag = _request(self.rfile, bind_turns=self.server.bind_turns)
            # A forced shutdown during read() also looks like EOF.
            if not self.server.admit(self.request):
                return
            outcome = "failed"
            binding = ""
            if self.server.bind_turns:
                reply, row = self.server.journal.exchange_record(path, raw, turn_tag=tag)
                if row is not None:
                    # Only for the private bridge. No model data, client IDs or headers.
                    binding = f"X-ProbeBox-Receipt: {observation_digest(row)}.{int(qualified_request(row))}\r\n"
            else:
                reply = self.server.journal.exchange(path, raw)
            if (
                type(reply.status) is not int
                or not 200 <= reply.status <= 599
                or not isinstance(reply.body, bytes)
                or len(reply.body) > MAX_RESPONSE
                or self.server.expired(self.request)
            ):
                return
            mime = "text/event-stream" if reply.streamed else "application/json"
            header = (
                f"HTTP/1.1 {reply.status} Response\r\nContent-Type: {mime}\r\n"
                f"Content-Length: {len(reply.body)}\r\n{binding}Connection: close\r\n\r\n"
            )
            self.wfile.write(header.encode("ascii"))
            self.wfile.write(reply.body)
            outcome = "accepted"
        finally:
            self.server.record(outcome)


class _Relay(socketserver.ThreadingTCPServer):
    address_family = getattr(socket, "AF_UNIX", None)
    request_queue_size = 8
    daemon_threads = True
    drain_timeout = 1.0
    bind_turns = False

    def __init__(self, path: Path, journal: RequestJournal):
        self.journal = journal
        self._lock = threading.Lock()
        self._idle = threading.Event()
        self._idle.set()
        self._active: dict[socket.socket, float] = {}
        self._closing = False
        self._counts = {"accepted": 0, "rejected": 0, "failed": 0}
        super().__init__(str(path), _Exchange, bind_and_activate=False)

    def counters(self) -> dict[str, int]:
        with self._lock:
            return dict(self._counts)

    def record(self, outcome: str) -> None:
        with self._lock:
            self._counts[outcome] += 1

    def verify_request(self, request, client_address) -> bool:
        # Bound host-side workers and buffers even for clients bypassing the bridge.
        with self._lock:
            if self._closing or len(self._active) >= self.request_queue_size:
                self._counts["rejected"] += 1
                return False
            self._active[request] = time.monotonic() + _Exchange.timeout
            self._idle.clear()
            return True

    def close_request(self, request) -> None:
        with self._lock:
            self._active.pop(request, None)
            if not self._active:
                self._idle.set()
        request.close()

    def handle_error(self, request, client_address) -> None:
        # Bad framing or an internal failure closes the connection without a traceback.
        pass

    def admit(self, request: socket.socket) -> bool:
        with self._lock:
            now = time.monotonic()
            if self._closing or now >= self._active[request]:
                return False
            # Framing is complete. The host transport must have its own shorter deadline.
            self._active[request] = now + 180
            return True

    def expired(self, request: socket.socket) -> bool:
        with self._lock:
            return self._closing or time.monotonic() >= self._active[request]

    def service_actions(self) -> None:
        # Enforce a whole-exchange deadline even on a slow but active connection.
        with self._lock:
            now = time.monotonic()
            for request, deadline in self._active.items():
                if self._closing or now >= deadline:
                    with suppress(OSError):
                        request.shutdown(socket.SHUT_RDWR)

    def stop(self) -> None:
        with self._lock:
            self._closing = True
        self.shutdown()
        self.service_actions()
        # A worker timeout must not hang forever in an operator callback. The
        # journal seals outstanding reservations as unknown and ignores late replies.
        if not self._idle.wait(timeout=self.drain_timeout):
            raise RuntimeError("Outstanding relay exchange at shutdown")


@contextmanager
def relay(socket_path: Path, journal: RequestJournal, *, bind_turns: bool = False) -> Iterator[_Relay]:
    """Listen only inside the fresh private run directory. Never remove a replacement."""
    if os.name != "posix" or _Relay.address_family is None:
        raise RuntimeError("The isolated model relay requires Unix sockets")
    parent = socket_path.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or stat.S_IMODE(parent.st_mode) != 0o700:
        raise ValueError("Expected a private attempt directory")
    with _Relay(socket_path, journal) as server:
        server.bind_turns = bind_turns
        server.server_bind()
        owned = socket_path.lstat()
        try:
            # The unprivileged worker receives a bind mount of this socket alone.
            socket_path.chmod(0o666)
            server.server_activate()
            thread = threading.Thread(target=server.serve_forever, args=(0.05,))
            thread.start()
            try:
                yield server
            finally:
                try:
                    server.stop()
                finally:
                    thread.join()
        finally:
            with suppress(FileNotFoundError):
                if os.path.samestat(owned, socket_path.lstat()):
                    socket_path.unlink()

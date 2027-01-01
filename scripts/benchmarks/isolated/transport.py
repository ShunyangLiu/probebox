"""One host-authorized HTTP exchange, without redirects, retries or proxy discovery."""

from __future__ import annotations

import http.client
import math
import re
import socket
import threading
import time
from contextlib import suppress
from typing import BinaryIO
from urllib.parse import SplitResult

from probebox.receipt_transport import TransportFailure
from probebox.request_receipts import MAX_RESPONSE, ModelReply


def _cause(exc: Exception) -> str:
    if isinstance(exc, TimeoutError):
        return "timeout"
    if isinstance(exc, http.client.IncompleteRead):
        return "truncated"
    if isinstance(exc, ConnectionError):
        return "disconnected"
    if isinstance(exc, (ValueError, http.client.HTTPException)):
        return "protocol"
    return "io"


def _connect(connection: http.client.HTTPConnection, deadline: float) -> None:
    # Resolver time and a sequence of address attempts can exceed socket.timeout.
    # Only connect in this thread. A late result can never post a request.
    ready, abandoned = threading.Event(), threading.Event()
    failure = None

    def connect() -> None:
        nonlocal failure
        try:
            connection.connect()
        except Exception as exc:
            failure = _cause(exc)
        finally:
            ready.set()
            if abandoned.is_set():
                with suppress(OSError):
                    connection.close()

    threading.Thread(target=connect, daemon=True).start()
    if not ready.wait(deadline - time.monotonic()) or time.monotonic() >= deadline:
        abandoned.set()
        raise TransportFailure("connect", "deadline")
    if failure:
        raise TransportFailure("connect", failure)


def _line(stream: BinaryIO) -> bytes:
    line = stream.readline(65537)
    if len(line) > 65536:
        raise http.client.LineTooLong("chunk line")
    if not line.endswith(b"\r\n"):
        raise http.client.IncompleteRead(b"")
    return line[:-2]


def _read_to(stream: BinaryIO, body: bytearray, end: int | None) -> None:
    # Keep each received prefix even if a later read times out or is cut short.
    limit = min(end, MAX_RESPONSE + 1) if end is not None else MAX_RESPONSE + 1
    while len(body) < limit:
        data = stream.read1(min(65536, limit - len(body)))
        if not data:
            if end is not None:
                raise http.client.IncompleteRead(b"")
            return
        body.extend(data)


def _read(reply: http.client.HTTPResponse, body: bytearray) -> None:
    if not reply.chunked:
        _read_to(reply, body, reply.length)
        return
    # HTTPResponse silently discards two arbitrary bytes after each chunk and
    # accepts EOF during trailers. Require actual boundaries before attesting EOF.
    stream = reply.fp
    while len(body) <= MAX_RESPONSE:
        size = _line(stream).partition(b";")[0].rstrip()
        if not re.fullmatch(rb"[0-9a-fA-F]+", size):
            raise http.client.HTTPException("Invalid chunk size")
        amount = int(size, 16)
        if not amount:
            while _line(stream):  # Discard any trailers up to the required empty line.
                pass
            return
        _read_to(stream, body, len(body) + amount)
        if len(body) <= MAX_RESPONSE and _line(stream):
            raise http.client.HTTPException("Invalid chunk boundary")


def post_once(
    origin: SplitResult, key: str, path: str, payload: bytes, *, stream: bool, timeout: float = 85
) -> ModelReply:
    """Use only the host's preapproved origin and path. Keep partial SSE in memory for reduction."""
    if (
        origin.scheme not in ("http", "https")
        or not origin.hostname
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("Invalid transport configuration")
    deadline = time.monotonic() + timeout
    factory = http.client.HTTPSConnection if origin.scheme == "https" else http.client.HTTPConnection
    connection = factory(origin.hostname, origin.port, timeout=timeout)
    connection.auto_open = False
    stage = "connect"
    body = bytearray()
    sse = False
    guard = None
    expired = threading.Event()
    try:
        _connect(connection, deadline)
        sock = connection.sock

        def interrupt() -> None:
            # A forced shutdown may also appear as clean EOF on a close-delimited response.
            expired.set()
            with suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)

        guard = threading.Timer(deadline - time.monotonic(), interrupt)
        guard.daemon = True
        guard.start()
        if time.monotonic() >= deadline:
            raise TransportFailure("connect", "deadline")
        stage = "send"
        expected = "text/event-stream" if stream else "application/json"
        connection.request(
            "POST",
            path,
            body=payload,
            headers={
                "Authorization": "Bearer " + key,
                "Content-Type": "application/json",
                "Accept": expected,
                "Accept-Encoding": "identity",
            },
        )
        stage = "headers"
        with connection.getresponse() as reply:
            status = reply.status
            result = ModelReply(status, b"")
            if status == 200:
                stage = "body"
                mime = reply.getheader("Content-Type", "").partition(";")[0].strip().lower()
                encoding = reply.getheader("Content-Encoding", "identity").strip().lower()
                length = reply.getheader("Content-Length")
                transfer = reply.getheader("Transfer-Encoding")
                if (
                    length is not None
                    and (not length.strip().isdigit() or reply.length is None or transfer is not None)
                ) or (transfer is not None and transfer.lower() != "chunked"):
                    raise http.client.HTTPException("Ambiguous response framing")
                if mime == expected and encoding == "identity":
                    sse = stream
                    _read(reply, body)
                    result = ModelReply(status, bytes(body), stream)
        if not expired.is_set() and time.monotonic() < deadline:
            return result
        cause = "deadline"
    except TransportFailure:
        raise
    except (OSError, http.client.HTTPException, ValueError) as exc:
        cause = "deadline" if expired.is_set() or time.monotonic() >= deadline else _cause(exc)
    finally:
        if guard is not None:
            guard.cancel()
        with suppress(OSError):
            connection.close()
    raise TransportFailure(
        stage,
        cause,
        upstream_status=200 if stage == "body" else None,
        body_started=bool(body),
        partial=bytes(body) if sse and len(body) <= MAX_RESPONSE else b"",
        streamed=sse,
    )

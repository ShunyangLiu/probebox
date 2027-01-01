"""Exercise the isolated SDK bridge with local loopback and a disposable Unix socket only."""

from __future__ import annotations

import http.client
import os
import runpy
import socket
import socketserver
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest

bridge = runpy.run_path(str(Path(__file__).parents[1] / "scripts/benchmarks/isolated/bridge.py"))["bridge"]
pytestmark = pytest.mark.skipif(os.name != "posix", reason="Unix model relay in the Linux benchmark")
_PATH = Path("fixture.sock")
_HEAD = b"POST /v1/chat/completions HTTP/1.1\r\n"
_DATA = b"Content-Length: 2\r\n\r\n{}"
_CHUNK = b"Transfer-Encoding: chunked\r\n\r\n"


def _response(body: bytes = b"{}", *, code: int = 200, mime: bytes = b"application/json") -> bytes:
    return (
        f"HTTP/1.1 {code} sensitive-upstream-reason\r\nContent-Length: {len(body)}\r\n".encode()
        + b"Content-Type: "
        + mime
        + b"\r\nSet-Cookie: sensitive-cookie\r\n"
        + b"Location: /sensitive-destination\r\nConnection: close\r\n\r\n"
        + body
    )


@pytest.fixture
def upstream(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    state = SimpleNamespace(
        calls=[], response=_response(), started=threading.Event(), release=threading.Event()
    )

    class Model(socketserver.StreamRequestHandler):
        timeout = 4

        def handle(self):
            line = self.rfile.readline()
            headers = http.client.parse_headers(self.rfile)
            body = self.rfile.read(int(headers["Content-Length"]))
            assert self.rfile.read(1) == b""
            state.calls.append((line, dict(headers), body))
            if state.response is None:
                # Simulate a partial upstream reply. It must not escape as a complete receipt.
                self.wfile.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    b"Content-Length: 2\r\nConnection: close\r\n\r\n{"
                )
                state.started.set()
                state.release.wait(4)
            else:
                self.wfile.write(state.response)

    with socketserver.ThreadingUnixStreamServer(str(_PATH), Model) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.02,))
        thread.start()
        try:
            yield state
        finally:
            server.shutdown()
            thread.join()


def _exchange(port, payload):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
        client.sendall(payload)
        client.shutdown(socket.SHUT_WR)
        with http.client.HTTPResponse(client) as response:
            response.begin()
            assert "sensitive" not in response.reason
            assert set(response.headers.keys()) == {"Content-Type", "Content-Length", "Connection"}
            assert response.headers["Connection"] == "close"
            return response.status, response.headers["Content-Type"], response.read()


def test_loopback_routes_keep_only_fixed_headers_and_exact_utf8_body(upstream, capsys):
    data = '{"model": "local", "prompt": "只读示例"}'.encode()
    headers = (
        b'Host: untrusted.example\r\nContent-Type: application/json; charset="UTF-8"\r\n'
        b"Authorization: Bearer sensitive-test\r\nX-Api-Key: sensitive-value\r\n"
        b"Cookie: sensitive-test\r\nX-Forwarded-Host: invalid.example\r\n"
    )
    with bridge(_PATH, port=0) as relay:
        assert relay.server_address == ("127.0.0.1", relay.port)
        for path in (b"/v1/chat/completions", b"/v1/responses", b"/v1/messages"):
            line = b"POST " + path + b" HTTP/1.1\r\n"
            request = line + headers + f"Content-Length: {len(data)}\r\n\r\n".encode() + data
            assert _exchange(relay.port, request) == (200, "application/json", b"{}")
            assert upstream.calls[-1] == (
                line,
                {"Host": "localhost", "Content-Type": "application/json", "Content-Length": str(len(data))},
                data,
            )
    assert relay.counters() == {"accepted": 3, "rejected": 0, "failed": 0}
    assert capsys.readouterr() == ("", "")
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", relay.port), timeout=1)


def test_chunked_input_is_reframed_and_sse_or_non_success_is_still_forwarded(upstream):
    events = b'data: {"model":"local"}\n\ndata: [DONE]\n\n'
    with bridge(_PATH, port=0) as relay:
        upstream.response = _response(events, mime=b"text/event-stream; charset=utf-8")
        request = _HEAD + _CHUNK + b'1\r\n{\r\nB\r\n"stream":1}\r\n0\r\n\r\n'
        assert _exchange(relay.port, request) == (200, "text/event-stream", events)
        _, headers, data = upstream.calls[0]
        assert headers["Content-Length"] == "12" and "Transfer-Encoding" not in headers
        assert data == b'{"stream":1}'
        upstream.response = _response(b'{"error":"busy"}', code=429)
        assert _exchange(relay.port, _HEAD + _DATA) == (429, "application/json", b'{"error":"busy"}')
    assert relay.counters() == {"accepted": 2, "rejected": 0, "failed": 0}


def test_unapproved_requests_and_ambiguous_framing_never_reach_the_model(upstream, capsys):
    bad = [
        b"GET /v1/responses HTTP/1.1\r\n\r\n",
        b"CONNECT localhost:8000 HTTP/1.1\r\n\r\n",
        b"POST /v1/responses?extra=1 HTTP/1.1\r\n" + _DATA,
        b"POST //v1/responses HTTP/1.1\r\n" + _DATA,
        b"POST http://untrusted.example/v1/responses HTTP/1.1\r\n" + _DATA,
        b"POST /v1/messages/ HTTP/1.1\r\n" + _DATA,
        b"POST /v1/images HTTP/1.1\r\n" + _DATA,
        _HEAD + b"Content-Encoding: gzip\r\n" + _DATA,
        _HEAD + b"Content-Type: text/plain\r\n" + _DATA,
        _HEAD + b"Content-Type: application/json;charset=GBK\r\n" + _DATA,
        _HEAD + b"Content-Length: 2\r\n" + _DATA,
        _HEAD + b"Content-Length: -1\r\n\r\n",
        _HEAD + b"Content-Length: 4194305\r\n\r\n",
        _HEAD + b"Content-Length: 3\r\n\r\n{}",
        _HEAD + b"Content-Length: 3\r\n\r\n{\xff}",
        _HEAD + b"Content-Length: 9\r\n\r\n" + b'{"a":NaN}',
        _HEAD + b"Content-Length: 2\r\n\r\n[]",
        _HEAD + b"Content-Length: 2\r\n\r\n{!",
        _HEAD + b"Content-Length: 2\r\n" + _CHUNK + b"2\r\n{}\r\n0\r\n\r\n",
        _HEAD + b"Transfer-Encoding: chunked\r\n" + _CHUNK,
        _HEAD + b"Transfer-Encoding: gzip, chunked\r\n\r\n",
        _HEAD + b" Content-Length: 2\r\n\r\n{}",
        _HEAD + b"\r\n{}",
        _HEAD + _CHUNK + b"2;ext=1\r\n{}\r\n0\r\n\r\n",
        _HEAD + _CHUNK + b"2\r\n{}\r\n0\r\nTrailer: 1\r\n\r\n",
        _HEAD + _CHUNK + b"2\r\n{}!\n0\r\n\r\n",
        _HEAD + _CHUNK + b"2\r\n{}\r\n",
        _HEAD + _CHUNK + b"1\r\n{\r\n400000\r\n",
        _HEAD + _CHUNK + b"-1\r\n",
    ]
    with bridge(_PATH, port=0) as relay:
        for payload in bad:
            code, _, data = _exchange(relay.port, payload)
            assert 400 <= code < 500 and data == b'{"error":"invalid_request"}', payload[:80]
    assert not upstream.calls
    assert relay.counters() == {"accepted": 0, "rejected": len(bad), "failed": 0}
    assert capsys.readouterr() == ("", "")


def test_body_limits_are_inclusive_and_oversized_or_uncertain_responses_fail(upstream):
    body = b'{"x":"' + b"x" * (4 * 1024**2 - 8) + b'"}'
    reply = b'{"x":"' + b"x" * (8 * 1024**2 - 8) + b'"}'
    upstream.response = _response(reply)
    with bridge(_PATH, port=0) as relay:
        assert _exchange(relay.port, _HEAD + b"Content-Length: 4194304\r\n\r\n" + body)[2] == reply
        for fields in [
            b"Content-Length: 8388609",
            b"Content-Length: 2\r\nContent-Length: 0",
            b"Content-Length: 2\r\nContent-Encoding: gzip",
            b"Transfer-Encoding: chunked",
            b"Content-Length: 2\r\nContent-Type: text/html",
            b"Content-Length: 9",
        ]:
            upstream.response = (
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" + fields + b"\r\n\r\n{}"
            )
            assert _exchange(relay.port, _HEAD + _DATA) == (
                502,
                "application/json",
                b'{"error":"provider_unavailable"}',
            )
    assert relay.counters() == {"accepted": 1, "rejected": 0, "failed": 6}


def test_transport_failure_never_echoes_the_socket_path(tmp_path, capsys):
    with bridge(tmp_path / "sensitive-test.sock", port=0) as relay:
        assert _exchange(relay.port, _HEAD + _DATA) == (
            502,
            "application/json",
            b'{"error":"provider_unavailable"}',
        )
    assert relay.counters() == {"accepted": 0, "rejected": 0, "failed": 1}
    assert capsys.readouterr() == ("", "")


def test_distinct_concurrent_connections_get_individual_receipts(upstream):
    with bridge(_PATH, port=0) as relay, ThreadPoolExecutor(4) as pool:
        calls = [_HEAD + _DATA, _HEAD + b"\r\n"] * 8
        assert [r[0] for r in pool.map(lambda p: _exchange(relay.port, p), calls)] == [200, 411] * 8
        saved = relay.counters()
        saved["accepted"] = 0
    assert len(upstream.calls) == 8 and relay.counters() == {"accepted": 8, "rejected": 8, "failed": 0}


def test_exit_closes_an_active_provider_and_never_accepts_a_partial_reply(upstream):
    upstream.response = None
    with bridge(_PATH, port=0) as relay:
        cli = socket.create_connection(("127.0.0.1", relay.port), timeout=3)
        try:
            cli.sendall(_HEAD + _DATA)
            assert upstream.started.wait(3)
        finally:
            cli.close()
        then = time.monotonic()
    upstream.release.set()
    assert time.monotonic() - then < 3
    assert relay.counters() == {"accepted": 0, "rejected": 0, "failed": 1}


def test_closing_during_request_preparation_prevents_a_late_unix_connection(upstream, monkeypatch):
    ready, release = threading.Event(), threading.Event()
    prepare = http.client.HTTPConnection.putrequest

    def delayed(*args, **kwargs):
        ready.set()
        assert release.wait(4)
        return prepare(*args, **kwargs)

    def wait_for_close(client):
        try:
            return client.recv(1)
        finally:
            release.set()

    monkeypatch.setattr(http.client.HTTPConnection, "putrequest", delayed)
    with ThreadPoolExecutor(1) as pool, socket.socket() as client:
        client.settimeout(3)
        with bridge(_PATH, port=0) as relay:
            client.connect(("127.0.0.1", relay.port))
            client.sendall(_HEAD + _DATA)
            assert ready.wait(2)
            closed = pool.submit(wait_for_close, client)
        assert closed.result() == b""
    assert not upstream.calls
    assert relay.counters() == {"accepted": 0, "rejected": 0, "failed": 1}

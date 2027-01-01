"""Exercise the host admission boundary using only a local fixture and temporary sockets."""

from __future__ import annotations

import errno
import http.client
import json
import os
import runpy
import socket
import stat
import threading
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock

import pytest

from probebox.request_receipts import MAX_RESPONSE, ModelReply, ModelRoute, RequestJournal

_DIR = Path(__file__).parents[1] / "scripts/benchmarks/isolated"
_HOST = runpy.run_path(str(_DIR / "relay.py"))
relay = _HOST["relay"]
bridge = runpy.run_path(str(_DIR / "bridge.py"))["bridge"]
pytestmark = pytest.mark.skipif(os.name != "posix", reason="Unix model socket in the Linux benchmark")
_CHAT = "/v1/chat/completions"
_DATA = b'{"model":"local"}'
_HEAD = (
    b"POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\n"
    b"Content-Type: application/json\r\nContent-Length: "
)
_WIRE = _HEAD + str(len(_DATA)).encode() + b"\r\n\r\n" + _DATA
_SSE = b'data: {"model":"bound","choices":[{"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n'


@pytest.fixture
def path(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # Keep Unix filenames short on macOS.
    root = Path("attempt")
    root.mkdir(mode=0o700)
    return root / "fixture.sock"


def _journal(send, protocol="chat"):
    route = ModelRoute(protocol, "local", "fixture", ("bound",), 1, 10)
    return RequestJournal(Path("evidence"), route, send, source="fixture")


def _call(port, path, data):
    with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=3)) as client:
        client.request("POST", path, data, {"Authorization": "Bearer sensitive-test"})
        with client.getresponse() as response:
            return response.status, response.headers["Content-Type"], response.read()


def _client(path):
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(3)
    client.connect(str(path))
    return client


@pytest.mark.parametrize(
    ("protocol", "route", "reply"),
    [
        ("chat", _CHAT, ModelReply(200, _SSE, streamed=True)),
        ("responses", "/v1/responses", ModelReply(200, b'{"model":"bound","status":"completed"}')),
        ("messages", "/v1/messages", ModelReply(200, b'{"model":"bound","stop_reason":"end_turn"}')),
    ],
)
def test_only_the_fixed_route_body_reaches_the_host_journal(path, protocol, route, reply):
    send = Mock(return_value=reply)
    journal = _journal(send, protocol)
    request = b'{"model":"local","stream":true}' if reply.streamed else _DATA
    mime = "text/event-stream" if reply.streamed else "application/json"
    with relay(path, journal) as endpoint, bridge(path, port=0) as sdk:
        assert path.is_socket() and stat.S_IMODE(path.stat().st_mode) == 0o666
        assert _call(sdk.port, route, request) == (200, mime, reply.body)
    assert not path.exists()
    assert endpoint.counters() == sdk.counters() == {"accepted": 1, "rejected": 0, "failed": 0}
    send.assert_called_once()
    forwarded, payload = send.call_args.args
    assert forwarded == route and json.loads(payload)["model"] == "fixture"
    assert b"sensitive-test" not in payload + journal.path.read_bytes()
    summary = journal.seal()
    assert summary["all_matched"] and summary["verified"] == summary["rows"] == 1


def test_rejections_and_failures_are_distinguishable_across_both_hops(path, capsys):
    send = Mock(side_effect=OSError("sensitive-host-error"))
    journal = _journal(send)
    with relay(path, journal) as endpoint, bridge(path, port=0) as sdk:
        assert _call(sdk.port, _CHAT + "?x=1", _DATA)[0] == 404
        assert _call(sdk.port, "/v1/messages", _DATA)[0] == 400
        assert _call(sdk.port, _CHAT, b'{"model":"other"}')[0] == 400
        status, _, data = _call(sdk.port, _CHAT, _DATA)
        assert status == 502 and b"sensitive" not in data
        assert _call(sdk.port, _CHAT, _DATA)[0] == 429
    send.assert_called_once()
    assert sdk.counters() == {"accepted": 4, "rejected": 1, "failed": 0}
    assert endpoint.counters() == {"accepted": 4, "rejected": 0, "failed": 0}
    result = journal.seal()
    assert result["rows"] == 4 and result["rejected"] == 3 and result["unknown"] == 1
    assert b"sensitive" not in journal.path.read_bytes()
    assert capsys.readouterr() == ("", "")


def test_direct_untrusted_clients_must_match_the_entire_private_frame(path, capsys):
    journal = Mock()
    invalid = [
        _WIRE.replace(b"POST", b"GET"),
        _WIRE.replace(b"/v1", b"http://example.invalid/v1"),
        _WIRE.replace(b"/v1", b"//v1"),
        _WIRE.replace(b"completions", b"completions?x=1"),
        _WIRE.replace(b"localhost", b"example.invalid"),
        _WIRE.replace(b"Host:", b"Authorization: sensitive\r\nHost:"),
        _WIRE.replace(b"Host:", b"Content-Length: 17\r\nHost:"),
        _WIRE.replace(b"Host:", b"Transfer-Encoding: chunked\r\nHost:"),
        _WIRE.replace(b"json", b"json\r\nContent-Encoding: gzip"),
        _HEAD + b"4194305\r\n\r\n",
        _HEAD + b"0002\r\n\r\n{}",
        _HEAD + b"2\r\n\r\n[]",
        _HEAD + b"2\r\n\r\n\xff\xff",
        _HEAD + b"9\r\n\r\n" + b'{"v":NaN}',
        _WIRE[:-1],
        _WIRE + b"x",
        _WIRE + _WIRE,
    ]
    with relay(path, journal) as endpoint:
        for payload in invalid:
            with _client(path) as client:
                client.sendall(payload)
                try:
                    client.shutdown(socket.SHUT_WR)
                except OSError as error:
                    # macOS can see the peer reject a malformed header before half-close.
                    assert error.errno == errno.ENOTCONN
                assert client.recv(1) == b""
    journal.exchange.assert_not_called()
    assert endpoint.counters() == {"accepted": 0, "rejected": len(invalid), "failed": 0}
    assert capsys.readouterr() == ("", "")


def test_incomplete_journal_exchange_never_leaks_an_exception_or_oversized_body(path, capsys):
    journal = Mock()
    journal.exchange.side_effect = [
        RuntimeError("sensitive-host-error"),
        ModelReply(200, b"a" * (MAX_RESPONSE + 1)),
        ModelReply(100, b""),
    ]
    with relay(path, journal) as endpoint, bridge(path, port=0) as sdk:
        for _ in range(3):
            assert _call(sdk.port, _CHAT, _DATA) == (
                502,
                "application/json",
                b'{"error":"provider_unavailable"}',
            )
    assert endpoint.counters() == sdk.counters() == {"accepted": 0, "rejected": 0, "failed": 3}
    assert capsys.readouterr() == ("", "")


def test_stalled_or_excess_connections_are_rejected_without_faking_eof(path, monkeypatch):
    from types import SimpleNamespace

    clock = SimpleNamespace(now=0)
    clock.monotonic = lambda: clock.now
    monkeypatch.setitem(_HOST["_Relay"].admit.__globals__, "time", clock)
    entered = threading.Event()
    handle = _HOST["_Exchange"].handle

    def signal(self):
        entered.set()
        handle(self)

    monkeypatch.setattr(_HOST["_Exchange"], "handle", signal)
    monkeypatch.setattr(_HOST["_Relay"], "request_queue_size", 1)
    journal = Mock()
    with relay(path, journal) as endpoint, _client(path) as first:
        first.sendall(_WIRE)  # No write shutdown, so more bytes could still arrive.
        assert entered.wait(3)  # Exercise the host concurrency limit, not the kernel listen backlog.
        with _client(path) as extra:
            assert extra.recv(1) == b""
        clock.now += 15
        endpoint.service_actions()
        assert first.recv(1) == b""
    journal.exchange.assert_not_called()
    assert endpoint.counters() == {"accepted": 0, "rejected": 2, "failed": 0}


def test_shutdown_does_not_dispatch_a_waiting_request(path, monkeypatch):
    entered = threading.Event()
    exchange = _HOST["_Exchange"]
    handle = exchange.handle

    def signal(self):
        entered.set()
        handle(self)

    monkeypatch.setattr(exchange, "handle", signal)
    journal = Mock()
    with relay(path, journal) as endpoint:
        client = _client(path)
        client.sendall(_WIRE)
        assert entered.wait(2)
    with client:
        assert client.recv(1) == b""
    journal.exchange.assert_not_called()
    assert endpoint.counters()["rejected"] == 1 and not path.exists()


def test_private_parent_required_and_cleanup_never_removes_foreign_files(path):
    path.parent.chmod(0o755)
    with pytest.raises(ValueError), relay(path, Mock()):
        pytest.fail("Expected rejection of a public directory")
    path.parent.chmod(0o700)
    path.write_bytes(b"existing")
    with pytest.raises(OSError), relay(path, Mock()):
        pytest.fail("Refusing to replace an existing path")
    assert path.read_bytes() == b"existing"
    path.unlink()
    with pytest.raises(RuntimeError, match="cancelled"), relay(path, Mock()):
        path.unlink()
        path.write_bytes(b"replacement")
        raise RuntimeError("cancelled")
    assert path.read_bytes() == b"replacement"


def test_response_deadline_is_independent_of_the_short_framing_deadline(path, monkeypatch):
    from types import SimpleNamespace

    clock = SimpleNamespace(now=0)
    clock.monotonic = lambda: clock.now
    monkeypatch.setitem(_HOST["_Relay"].admit.__globals__, "time", clock)
    monkeypatch.setitem(bridge.__wrapped__.__globals__, "time", clock)

    def later(*_):
        clock.now += 30
        endpoint.service_actions()
        sdk.service_actions()
        return ModelReply(200, b'{"model":"bound","choices":[{"finish_reason":"stop"}]}')

    journal = _journal(later)
    with relay(path, journal) as endpoint, bridge(path, port=0) as sdk:
        assert _call(sdk.port, _CHAT, _DATA)[0] == 200
    assert journal.seal()["responses"] == 1


def test_lingering_host_callback_does_not_block_shutdown_or_change_a_sealed_attempt(path, monkeypatch):
    monkeypatch.setattr(_HOST["_Relay"], "drain_timeout", 0.1)
    entered, released, done = threading.Event(), threading.Event(), threading.Event()

    def pending(*_):
        entered.set()
        try:
            released.wait(4)
            return ModelReply(200, b'{"model":"bound","choices":[{"finish_reason":"stop"}]}')
        finally:
            done.set()

    journal = _journal(pending)
    try:
        with pytest.raises(RuntimeError, match="Outstanding"), relay(path, journal), _client(path) as client:
            client.sendall(_WIRE)
            client.shutdown(socket.SHUT_WR)
            assert entered.wait(2)
        assert not path.exists()
        summary = journal.seal()
        raw = journal.path.read_bytes()
        assert summary["unknown"] == summary["reserved"] == 1 and not summary["all_matched"]
    finally:
        released.set()
    assert done.wait(2) and journal.path.read_bytes() == raw

"""Exercise a host's one-shot relay on loopback, including incomplete HTTP framing."""

import http.client
import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock
from urllib.parse import urlsplit

import pytest

from probebox.receipt_audit import audit_journal
from probebox.receipt_transport import TransportFailure
from probebox.request_receipts import ModelReply, ModelRoute, RequestJournal

PATH = "/v1/responses"
TOKEN = "fake-host-authorization"
REQUEST = b'{"model":"glm-5.3","stream":true,"input":"hidden prompt"}'
SSE = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\n"
JSON = b"HTTP/1.1 200 OK\r\nContent-Type: Application/Json\r\n"
EVENT = (
    b'event: response.completed\ndata: {"type":"response.completed","response":{"status":"completed",'
    b'"model":"glm-5.3","output_text":"private model reply",'
    b'"usage":{"input_tokens":12,"output_tokens":7,"total_tokens":19}}}\n\n'
)


@pytest.fixture
def transport(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts/benchmarks"))
    from isolated import transport

    return transport


@contextmanager
def server(wire, *, stall=False):
    requests = []
    release = threading.Event()

    class Respond(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            requests.append((self.path, self.headers, self.rfile.read(int(self.headers["Content-Length"]))))
            self.wfile.write(wire)
            if stall:
                release.wait(8)

    with ThreadingHTTPServer(("127.0.0.1", 0), Respond) as httpd:
        worker = threading.Thread(target=httpd.serve_forever, args=(0.01,), daemon=True)
        worker.start()
        try:
            yield urlsplit(f"http://127.0.0.1:{httpd.server_port}")
        finally:
            release.set()
            httpd.shutdown()
            worker.join()
    assert len(requests) == 1
    path, headers, body = requests[0]
    assert path == PATH and json.loads(body)["model"] == "glm-5.3"
    assert headers["Content-Type"] == "application/json"
    assert headers["Authorization"] == "Bearer " + TOKEN
    assert headers["Accept-Encoding"] == "identity"
    assert headers["Accept"] == ("text/event-stream" if json.loads(body)["stream"] else "application/json")


def chunk(data):
    return b"%x\r\n" % len(data) + data + b"\r\n"


@pytest.mark.parametrize(
    "headers,content,stream,expected",
    [
        (JSON, b"Content-Length: 3\r\n\r\n{}\n", False, b"{}\n"),
        (SSE, b"\r\n" + EVENT, True, EVENT),
        (
            SSE,
            b"Transfer-Encoding: chunked\r\n\r\n3;id=x\r\nabc\r\n0\r\nX-Trailer: test\r\n\r\n",
            True,
            b"abc",
        ),
        (
            SSE,
            b"Transfer-Encoding: chunked\r\n\r\n" + chunk(EVENT[:4]) + chunk(EVENT[4:]) + b"0\r\n\r\n",
            True,
            EVENT,
        ),
    ],
)
def test_one_post_preserves_the_response_bytes(transport, headers, content, stream, expected, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("NO_PROXY", "")
    payload = REQUEST if stream else REQUEST.replace(b"true", b"false")
    with server(headers + content) as origin:
        assert transport.post_once(origin, TOKEN, PATH, payload, stream=stream) == ModelReply(
            200, expected, stream
        )


@pytest.mark.parametrize("code", [301, 307, 401, 429, 502])
def test_no_retry_redirect_or_error_body(transport, code):
    wire = b"HTTP/1.1 %d Status\r\nLocation: /followup\r\n\r\nsecret error" % code
    with server(wire) as origin:
        assert transport.post_once(origin, TOKEN, PATH, REQUEST, stream=True) == ModelReply(code, b"")


@pytest.mark.parametrize(
    "metadata",
    [
        b"Content-Type: application/json",
        b"Content-Type: text/plain",
        b"Content-Type: text/event-stream\r\nContent-Encoding: gzip",
    ],
)
def test_stream_type_and_encoding_must_match(transport, metadata):
    with server(b"HTTP/1.1 200 OK\r\n" + metadata + b"\r\n\r\n" + EVENT) as origin:
        assert transport.post_once(origin, TOKEN, PATH, REQUEST, stream=True) == ModelReply(200, b"")


@pytest.mark.parametrize("size", [15, 16, 17, 29])
def test_response_limit_reads_at_most_one_extra_byte(transport, monkeypatch, size):
    monkeypatch.setattr(transport, "MAX_RESPONSE", 16)
    data = b"x" * size
    with server(SSE + b"Content-Length: %d\r\n\r\n" % size + data) as origin:
        result = transport.post_once(origin, TOKEN, PATH, REQUEST, stream=True)
    assert result.body == data[:17]


@pytest.mark.parametrize(
    "wire,stream,stage,cause,started,partial",
    [
        (b"", True, "headers", "disconnected", False, b""),
        (b"private invalid status\r\n", True, "headers", "protocol", False, b""),
        (SSE + b"Content-Length: 6\r\n\r\n", True, "body", "truncated", False, b""),
        (SSE + b"Content-Length: 6\r\n\r\nabc", True, "body", "truncated", True, b"abc"),
        (JSON + b"Content-Length: 6\r\n\r\nabc", False, "body", "truncated", True, b""),
        (SSE + b"Transfer-Encoding: chunked\r\n\r\n6\r\nabc", True, "body", "truncated", True, b"abc"),
        (SSE + b"Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r", True, "body", "truncated", True, b"abc"),
        (SSE + b"Content-Length: 3\r\nContent-Length: 2\r\n\r\nabc", True, "body", "protocol", False, b""),
        (
            SSE + b"Content-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
            True,
            "body",
            "protocol",
            False,
            b"",
        ),
    ],
)
def test_transport_break_keeps_only_closed_diagnostics_and_an_in_memory_sse_prefix(
    transport, wire, stream, stage, cause, started, partial
):
    payload = REQUEST if stream else REQUEST.replace(b"true", b"false")
    with server(wire) as origin, pytest.raises(TransportFailure) as error:
        transport.post_once(origin, TOKEN, PATH, payload, stream=stream)
    e = error.value
    assert (e.stage, e.cause, e.body_started, e.partial) == (stage, cause, started, partial)
    assert e.upstream_status == (200 if stage == "body" else None)
    assert e.__context__ is None and "private" not in repr(e) and TOKEN not in str(e)


@pytest.mark.parametrize(
    "method,exc,stage,cause",
    [
        ("connect", OSError("private address"), "connect", "io"),
        ("request", BrokenPipeError("private key"), "send", "disconnected"),
        ("request", TimeoutError("private key"), "send", "timeout"),
        ("getresponse", TimeoutError("private key"), "headers", "timeout"),
    ],
)
def test_socket_faults_are_redacted_and_the_call_is_not_repeated(
    transport, monkeypatch, method, exc, stage, cause
):
    conn = Mock()
    getattr(conn, method).side_effect = exc
    factory = Mock(return_value=conn)
    monkeypatch.setattr(http.client, "HTTPSConnection", factory)
    with pytest.raises(TransportFailure) as error:
        transport.post_once(urlsplit("https://unit.invalid"), TOKEN, PATH, REQUEST, stream=True)
    e = error.value
    assert (e.stage, e.cause, e.upstream_status, e.body_started, e.partial) == (
        stage,
        cause,
        None,
        False,
        b"",
    )
    assert e.__context__ is None and "private" not in repr(e)
    factory.assert_called_once_with("unit.invalid", None, timeout=85)
    assert conn.auto_open is False and conn.request.call_count == int(stage != "connect")
    conn.close.assert_called_once()


def test_deadline_cannot_turn_close_delimited_eof_into_success(transport):
    with server(SSE + b"\r\n" + EVENT, stall=True) as origin, pytest.raises(TransportFailure) as error:
        transport.post_once(origin, TOKEN, PATH, REQUEST, stream=True, timeout=1.5)
    e = error.value
    assert (e.stage, e.cause, e.partial) == ("body", "deadline", EVENT)


def test_a_late_connect_is_discarded_before_sending(transport, monkeypatch):
    release, returned, closed = threading.Event(), threading.Event(), threading.Event()
    conn = Mock()

    def connect():
        release.wait(8)
        returned.set()

    def close():
        if returned.is_set():
            closed.set()

    conn.connect.side_effect = connect
    conn.close.side_effect = close
    monkeypatch.setattr(http.client, "HTTPConnection", Mock(return_value=conn))
    try:
        with pytest.raises(TransportFailure) as error:
            transport.post_once(urlsplit("http://unit.invalid"), TOKEN, PATH, REQUEST, stream=True, timeout=1)
        assert (error.value.stage, error.value.cause) == ("connect", "deadline")
        assert not returned.is_set()
    finally:
        release.set()
    assert closed.wait(5)
    conn.request.assert_not_called()


@pytest.mark.parametrize(
    "suffix,reason",
    [
        (b"\r\n0", "truncated"),
        (b"\r\n0\r\n", "truncated"),
        (b"\r\n0\r\nTrailer: x\r\n", "truncated"),
        (b"XX0\r\n\r\n", "protocol"),
        (b"\r\n-1\r\n", "protocol"),
    ],
)
def test_chunk_boundaries_are_required_even_after_a_terminal_event(transport, suffix, reason):
    wire = SSE + b"Transfer-Encoding: chunked\r\n\r\n" + chunk(EVENT)[:-2] + suffix
    with server(wire) as origin, pytest.raises(TransportFailure) as error:
        transport.post_once(origin, TOKEN, PATH, REQUEST, stream=True)
    e = error.value
    assert (e.stage, e.cause, e.partial) == ("body", reason, EVENT)


def test_terminal_frame_followed_by_missing_final_chunk_cannot_resume_or_bill(transport, tmp_path):
    wire = SSE + b"Transfer-Encoding: chunked\r\n\r\n" + chunk(EVENT)
    route = ModelRoute("responses", "glm-5.3", "glm-5.3", ("glm-5.3",), 8, 1400)
    with server(wire) as origin:

        def send(path, body):
            return transport.post_once(origin, TOKEN, path, body, stream=True)

        journal = RequestJournal(tmp_path / "attempt", route, send, source="fixture")
        first = journal.exchange(PATH, REQUEST)
        assert first.status == 502 and not first.streamed
        assert journal.exchange(PATH, REQUEST).status == 409
        receipt = journal.seal()
    raw = journal.path.read_bytes()
    assert not audit_journal(raw, receipt, route=route, attempt=journal.attempt, source="fixture")
    assert receipt["unknown"] == receipt["reserved"] == receipt["rejected"] == 1
    assert receipt["usage"]["total_tokens"] == {"reported": None, "missing": 1}
    failed, blocked = map(json.loads, raw.splitlines())
    assert blocked["reason"] == "attempt_blocked"
    assert failed["transport"] == {
        "stage": "body",
        "cause": "truncated",
        "upstream_status": 200,
        "body_started": True,
        "observed_usage": {"input_tokens": 12, "output_tokens": 7, "total_tokens": 19},
    }
    evidence = raw + json.dumps(receipt).encode() + first.body
    assert all(x not in evidence for x in (TOKEN.encode(), b"hidden prompt", b"private model reply"))

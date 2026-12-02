"""Tests for HTTP polling, `${ENV_VAR}` expansion, block extraction, and `[*]` token aggregation."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from probebox.config import HttpTargetSpec, instantiate_target
from probebox.targets.http_target import HttpTarget
from probebox.targets.http_target_extract import render_payload
from probebox.targets.http_target_polling import HttpPollingSpec


class _PollingServer:
    def __init__(self, mode: str = "success") -> None:
        self.mode = mode
        self.received: list[dict[str, Any]] = []
        self._job_counter = 0
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> str:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8", errors="ignore") or "{}"
                body = json.loads(raw)
                parent.received.append({"path": self.path, "body": body})
                if self.path == "/submit":
                    parent._job_counter += 1
                    payload = {"job_id": f"job-{parent._job_counter}", "status": "queued"}
                elif parent.mode == "fail":
                    payload = {"status": "failed"}
                elif parent.mode == "running":
                    payload = {"status": "running"}
                else:
                    payload = {
                        "status": "done",
                        "reply": f"done:{body.get('job_id')}",
                        "usage": {"input_tokens": 5, "output_tokens": 2, "total_tokens": 7},
                    }
                self._send_json(payload)

            def _send_json(self, payload: dict[str, Any]) -> None:
                out = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, format: str, *args: Any) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return f"http://127.0.0.1:{self._server.server_address[1]}"

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2)


def _polling_spec(base: str, **overrides: Any) -> HttpTargetSpec:
    kwargs: dict[str, Any] = {
        "name": "poll",
        "url": f"{base}/submit",
        "request_template": {"prompt": "{{prompt}}"},
        "response_path": "reply",
        "polling": HttpPollingSpec(
            job_id_path="job_id",
            status_path="status",
            status_url=f"{base}/poll",
            poll_interval_seconds=0.01,
        ),
    }
    kwargs.update(overrides)
    return HttpTargetSpec(**kwargs)


@pytest.mark.anyio
async def test_http_polling_success_fail_timeout() -> None:
    srv = _PollingServer(mode="success")
    base = srv.start()
    try:
        ok = instantiate_target(_polling_spec(base))
        try:
            reply = await ok.send("hello", session_id="s1")
            assert reply.reply == "done:job-1"
            assert reply.usage is not None and reply.usage["input_tokens"] == 5
            assert srv.received[0]["body"] == {"prompt": "hello"}
            assert srv.received[1]["body"] == {"job_id": "job-1"}
        finally:
            await ok.teardown()

        srv.mode = "fail"
        srv.received.clear()
        fail = instantiate_target(_polling_spec(base, name="poll-fail"))
        try:
            with pytest.raises(RuntimeError, match="failed with status 'failed'"):
                await fail.send("x", session_id="s2")
        finally:
            await fail.teardown()

        srv.mode = "running"
        timeout = instantiate_target(
            _polling_spec(
                base,
                name="poll-timeout",
                polling=HttpPollingSpec(
                    job_id_path="job_id",
                    status_path="status",
                    status_url=f"{base}/poll",
                    timeout_seconds=0.2,
                    poll_interval_seconds=0.05,
                ),
            )
        )
        try:
            with pytest.raises(RuntimeError, match="timed out"):
                await timeout.send("x", session_id="s3")
        finally:
            await timeout.teardown()
    finally:
        srv.stop()


def test_request_template_env_expansion(monkeypatch: pytest.MonkeyPatch) -> None:
    """`${ENV_VAR}` expands at send time (single pass), `$${VAR}` is literal, and a
    missing var raises at construction without leaking values."""
    monkeypatch.setenv("PROBEBOX_TEST_APP_ID", "app-secret-value")
    monkeypatch.setenv("PROBEBOX_TEST_LITERAL", "literal-{{confirmed}}")
    target = HttpTarget(
        name="env",
        url="http://127.0.0.1:1/chat",
        request_template={
            "appId": "${PROBEBOX_TEST_APP_ID}",
            "literal": "${PROBEBOX_TEST_LITERAL}",
            "escaped": "$${PROBEBOX_TEST_APP_ID}",
            "prompt": "{{prompt}}",
        },
    )
    # The stored template stays unexpanded; env values are substituted at send time.
    assert target.request_template["appId"] == "${PROBEBOX_TEST_APP_ID}"
    assert target.request_template["prompt"] == "{{prompt}}"

    rendered = render_payload(
        target.request_template, prompt="hi", session_id="s1", confirmed=True
    )
    assert rendered["appId"] == "app-secret-value"
    assert rendered["literal"] == "literal-{{confirmed}}"  # not double-rendered
    assert rendered["escaped"] == "${PROBEBOX_TEST_APP_ID}"  # `$${VAR}` escape
    assert rendered["prompt"] == "hi"

    monkeypatch.delenv("PROBEBOX_TEST_MISSING", raising=False)
    with pytest.raises(RuntimeError, match="PROBEBOX_TEST_MISSING") as exc_info:
        HttpTarget(
            name="env-missing",
            url="http://127.0.0.1:1/chat",
            request_template={"appId": "${PROBEBOX_TEST_MISSING}"},
        )
    assert "app-secret-value" not in str(exc_info.value)


def test_usage_token_paths_no_fallback_to_placeholder() -> None:
    """Explicit token paths are authoritative; empty arrays don't fall back to `1/1/1` usage."""
    target = HttpTarget(
        name="u",
        url="http://127.0.0.1:1/chat",
        usage_token_paths={"input_tokens": "responseData[*].inputTokens"},
    )
    data = {
        "responseData": [],
        "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 1},
    }
    assert target._extract_generic_usage(data, session_id="s1") is None


@pytest.mark.anyio
async def test_fastgpt_detail_blocks_and_wildcard_usage() -> None:
    """FastGPT detail=true block arrays and `[*]` token aggregation ignore placeholder usage."""

    class FastGPTHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            payload = json.dumps(
                {
                    "choices": [
                        {
                            "message": {
                                "content": [
                                    {"reasoning": "internal thinking"},
                                    {"tools": [{"name": "search"}]},
                                    {"text": {"content": "Hello FastGPT"}},
                                ]
                            }
                        }
                    ],
                    "responseData": [
                        {"inputTokens": 100, "outputTokens": 20},
                        {"inputTokens": 50, "outputTokens": 30},
                    ],
                    "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 1},
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), FastGPTHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        target = instantiate_target(
            HttpTargetSpec(
                name="fastgpt",
                url=f"http://127.0.0.1:{port}/chat",
                response_path="choices.0.message.content",
                usage_token_paths={
                    "input_tokens": "responseData[*].inputTokens",
                    "output_tokens": "responseData[*].outputTokens",
                },
            )
        )
        try:
            reply = await target.send("hi", session_id="s1")
            assert reply.reply == "Hello FastGPT"
            assert reply.reasoning == "internal thinking"
            assert reply.usage is not None
            assert reply.usage["input_tokens"] == 150
            assert reply.usage["output_tokens"] == 50
            assert reply.usage["total_tokens"] == 200
        finally:
            await target.teardown()
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.anyio
@pytest.mark.parametrize("secret", ["app-secret-value", 'app-secret\\x\ny"'])
async def test_http_error_echo_redacts_env_secret(monkeypatch: pytest.MonkeyPatch, secret: str) -> None:
    """A target echoing an expanded `${ENV_VAR}` value in an error never leaks it back."""
    monkeypatch.setenv("PROBEBOX_TEST_APP_ID", secret)

    class EchoHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8", errors="ignore") or "{}")
            out = json.dumps({"error": f"bad appId {body.get('appId')}"}).encode("utf-8")
            self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), EchoHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        target = instantiate_target(
            HttpTargetSpec(
                name="echo",
                url=f"http://127.0.0.1:{port}/chat",
                request_template={"appId": "${PROBEBOX_TEST_APP_ID}", "prompt": "{{prompt}}"},
            )
        )
        try:
            with pytest.raises(RuntimeError) as exc_info:
                await target.send("hi", session_id="s1")
            assert "app-secret" not in str(exc_info.value)
            assert "bad appId" not in str(exc_info.value)
        finally:
            await target.teardown()
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.anyio
async def test_http_polling_submit_202_accepted() -> None:
    """A `202 Accepted` submit response with a valid `job_id` still enters polling."""

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8", errors="ignore") or "{}"
            body = json.loads(raw)
            if self.path == "/submit":
                payload, code = {"job_id": "job-202", "status": "queued"}, 202
            else:
                payload, code = {"status": "done", "reply": f"done:{body.get('job_id')}"}, 200
            out = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        target = instantiate_target(_polling_spec(base))
        try:
            reply = await target.send("hello", session_id="s1")
            assert reply.reply == "done:job-202"
        finally:
            await target.teardown()
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.anyio
async def test_http_polling_late_done_times_out() -> None:
    """A `done` arriving after the deadline is a timeout, not a success."""

    class SlowHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            if self.path == "/submit":
                payload = {"job_id": "job-slow", "status": "queued"}
            else:
                time.sleep(0.5)  # completes well past the deadline
                payload = {"status": "done", "reply": "late"}
            out = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), SlowHandler)
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        target = instantiate_target(
            _polling_spec(
                base,
                polling=HttpPollingSpec(
                    job_id_path="job_id",
                    status_path="status",
                    status_url=f"{base}/poll",
                    timeout_seconds=0.1,
                    poll_interval_seconds=0.05,
                ),
            )
        )
        try:
            with pytest.raises(RuntimeError, match="timed out"):
                await target.send("x", session_id="s1")
        finally:
            await target.teardown()
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.anyio
async def test_http_polling_max_attempts_immediate() -> None:
    """Reaching the attempt limit stops immediately (no trailing poll interval)."""
    srv = _PollingServer(mode="running")
    base = srv.start()
    try:
        target = instantiate_target(
            _polling_spec(
                base,
                polling=HttpPollingSpec(
                    job_id_path="job_id",
                    status_path="status",
                    status_url=f"{base}/poll",
                    max_attempts=1,
                    poll_interval_seconds=10.0,
                    timeout_seconds=30.0,
                ),
            )
        )
        try:
            t0 = time.monotonic()
            with pytest.raises(RuntimeError, match="max_attempts"):
                await target.send("x", session_id="s1")
            assert time.monotonic() - t0 < 1.0
            assert len(srv.received) == 2  # one submit + one poll, no extra wait
        finally:
            await target.teardown()
    finally:
        srv.stop()


@contextmanager
def _serve(respond: Callable[[str, dict[str, Any]], tuple[str, bytes]]) -> Iterator[str]:
    """Run a local HTTP server whose POST replies come from `respond(path, body)`."""

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8", errors="ignore") or "{}")
            content_type, out = respond(self.path, body)
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}"
    finally:
        srv.shutdown()
        srv.server_close()


def _json(payload: Any) -> tuple[str, bytes]:
    return "application/json", json.dumps(payload).encode("utf-8")


async def _send_once(spec: HttpTargetSpec) -> Any:
    target = instantiate_target(spec)
    try:
        return await target.send("hi", session_id="s1")
    finally:
        await target.teardown()


@pytest.mark.anyio
async def test_http_polling_zero_interval_continues() -> None:
    """`poll_interval_seconds=0` keeps polling immediately until a terminal status arrives."""
    polls: list[int] = []

    def respond(path: str, body: dict[str, Any]) -> tuple[str, bytes]:
        if path == "/submit":
            return _json({"job_id": "job-z", "status": "queued"})
        polls.append(1)
        return _json({"status": "running"} if len(polls) == 1 else {"status": "done", "reply": "zero-ok"})

    with _serve(respond) as base:
        polling = HttpPollingSpec(
            job_id_path="job_id",
            status_path="status",
            status_url=f"{base}/poll",
            poll_interval_seconds=0,
            timeout_seconds=5.0,
        )
        reply = await _send_once(_polling_spec(base, polling=polling))
    assert reply.reply == "zero-ok"


@pytest.mark.anyio
@pytest.mark.parametrize("first", [[], [{"text": "  "}, "\n"]])
async def test_http_fallback_skips_blank_array_for_text(first: Any) -> None:
    """A fallback array yielding no/blank text keeps searching and finds a later `text` string."""
    with _serve(lambda _p, _b: _json({"reply": first, "text": "旧接口正文"})) as base:
        reply = await _send_once(HttpTargetSpec(name="fb", url=f"{base}/chat", response_path="missing.path"))
    assert reply.reply == "旧接口正文"


@pytest.mark.anyio
async def test_http_fallback_array_keeps_reasoning_blocks() -> None:
    """A selected fallback block array yields both its text and its `reasoning` blocks."""
    blocks = [{"reasoning": "think first"}, {"text": {"content": "final answer"}}]
    with _serve(lambda _p, _b: _json({"output": blocks})) as base:
        reply = await _send_once(HttpTargetSpec(name="fb", url=f"{base}/chat", response_path="missing.path"))
    assert reply.reply == "final answer"
    assert reply.reasoning == "think first"


_TRICKY_SECRET = 'app-secret\\line1\nline2"' + "x" * 400


@pytest.mark.anyio
@pytest.mark.parametrize("secret", ["app-secret-value", _TRICKY_SECRET])
@pytest.mark.parametrize("mode", ["empty_reply", "sse_error_typed", "sse_error_field", "sse_error_plain"])
async def test_http_diagnostics_never_echo_env_secret(
    monkeypatch: pytest.MonkeyPatch, secret: str, mode: str
) -> None:
    """Errors echoing an expanded `${ENV_VAR}` (even escaped or long) never carry the server text."""
    monkeypatch.setenv("PROBEBOX_TEST_APP_ID", secret)

    def respond(_path: str, body: dict[str, Any]) -> tuple[str, bytes]:
        echoed = body.get("appId")
        if mode == "empty_reply":
            return _json({"appId": echoed, "status": "ok"})
        if mode == "sse_error_typed":
            raw = "event: error\ndata: " + json.dumps({"error": {"detail": echoed}}) + "\n\n"
        elif mode == "sse_error_field":
            raw = "data: " + json.dumps({"event": "error", "message": {"detail": echoed}}) + "\n\n"
        else:
            raw = "event: error\ndata: bad " + json.dumps(echoed) + "\n\n"
        return "text/event-stream", raw.encode("utf-8")

    with _serve(respond) as base:
        spec = HttpTargetSpec(
            name="diag",
            url=f"{base}/chat",
            request_template={"appId": "${PROBEBOX_TEST_APP_ID}", "prompt": "{{prompt}}"},
            response_mode="json" if mode == "empty_reply" else "sse",
        )
        with pytest.raises(RuntimeError) as exc_info:
            await _send_once(spec)
    message = str(exc_info.value)
    assert "app-secret" not in message
    assert "'diag'" in message

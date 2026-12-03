"""Tests for OpenAI `/v1/responses` (JSON + SSE) and session-level `user` rotation."""

from __future__ import annotations

import json
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import httpx2
import pytest

from probebox.config import OpenAITargetSpec, instantiate_target
from probebox.targets.http_target import HttpTarget


@pytest.mark.anyio
async def test_openai_user_rotation() -> None:
    """Static `user` stays backward compatible; rotation and `{{session_uuid}}` isolate sessions."""
    captured: list[str | None] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8", errors="ignore") or "{}")
            captured.append(body.get("user"))
            out = json.dumps({"choices": [{"message": {"content": "ok"}}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    base = f"http://127.0.0.1:{srv.server_address[1]}/v1/chat/completions"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        static = instantiate_target(
            OpenAITargetSpec(name="static", url=base, response_mode="json")
        )
        try:
            await static.send("hi", session_id="s1")
            assert captured[-1] == "s1"
        finally:
            await static.teardown()

        rotate = instantiate_target(
            OpenAITargetSpec(
                name="rotate", url=base, response_mode="json", rotate_user_per_session=True
            )
        )
        try:
            await rotate.send("hi", session_id="s1")
            first = captured[-1]
            assert first != "s1"
            await rotate.send("hi", session_id="s1")
            assert captured[-1] == first  # stable within a session
            await rotate.send("hi", session_id="s2")
            assert captured[-1] != first  # rotates across sessions
        finally:
            await rotate.teardown()

        templated = instantiate_target(
            OpenAITargetSpec(name="tpl", url=base, response_mode="json", user="agent-{{session_uuid}}")
        )
        try:
            await templated.send("hi", session_id="s1")
            value = captured[-1]
            assert value is not None and value.startswith("agent-")
            assert value != "agent-s1"
        finally:
            await templated.teardown()
    finally:
        srv.shutdown()
        srv.server_close()


class _ResponsesServer:
    def __init__(self, *, streaming: bool = False) -> None:
        self.streaming = streaming
        self.received: list[dict[str, Any]] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> str:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8", errors="ignore") or "{}"
                body = json.loads(raw)
                parent.received.append(body)
                if parent.streaming:
                    self._send_sse(body)
                else:
                    self._send_json(body)

            def _send_json(self, body: dict[str, Any]) -> None:
                prev = body.get("previous_response_id")
                payload = json.dumps(
                    {
                        "id": "resp-json-1",
                        "model": "demo",
                        "output": [
                            {
                                "type": "message",
                                "content": [
                                    {"type": "output_text", "text": f"reply(prev={prev})"}
                                ],
                            }
                        ],
                        "usage": {"input_tokens": 9, "output_tokens": 4, "total_tokens": 13},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def _send_sse(self, body: dict[str, Any]) -> None:
                prev = body.get("previous_response_id")
                events = [
                    ("response.output_text.delta", {"type": "response.output_text.delta", "delta": "Streamed "}),
                    ("response.output_text.delta", {"type": "response.output_text.delta", "delta": f"responses(prev={prev})"}),
                    ("response.reasoning_summary_text.delta", {"type": "response.reasoning_summary_text.delta", "delta": "thinking aloud"}),
                    (
                        "response.completed",
                        {
                            "type": "response.completed",
                            "response": {
                                "id": "resp-sse-1",
                                "model": "demo",
                                "usage": {"input_tokens": 11, "output_tokens": 6, "total_tokens": 17},
                            },
                        },
                    ),
                ]
                lines: list[str] = []
                for event, data in events:
                    lines.append(f"event: {event}\n")
                    lines.append(f"data: {json.dumps(data)}\n\n")
                lines.append("data: [DONE]\n\n")
                raw = "".join(lines).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format: str, *args: Any) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return f"http://127.0.0.1:{self._server.server_address[1]}/v1/responses"

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2)


@pytest.mark.anyio
async def test_openai_responses_json_and_reset() -> None:
    """Non-streaming Responses JSON decodes output_text and chains previous_response_id."""
    srv = _ResponsesServer(streaming=False)
    base = srv.start()
    try:
        target = instantiate_target(
            OpenAITargetSpec(
                name="responses-json",
                url=base,
                model="demo",
                api_mode="responses",
                response_mode="json",
            )
        )
        try:
            r1 = await target.send("hello", session_id="s1")
            assert r1.reply == "reply(prev=None)"
            assert r1.usage is not None and r1.usage["total_tokens"] == 13

            r2 = await target.send("again", session_id="s1")
            assert r2.reply == "reply(prev=resp-json-1)"
            assert srv.received[-1]["previous_response_id"] == "resp-json-1"

            await target.reset("s1")
            r3 = await target.send("fresh", session_id="s1")
            assert r3.reply == "reply(prev=None)"
            assert "previous_response_id" not in srv.received[-1]
        finally:
            await target.teardown()
    finally:
        srv.stop()


@pytest.mark.anyio
async def test_openai_responses_sse() -> None:
    """SSE Responses decodes output_text deltas, reasoning, and response.completed usage."""
    srv = _ResponsesServer(streaming=True)
    base = srv.start()
    try:
        target = instantiate_target(
            OpenAITargetSpec(
                name="responses-sse",
                url=base,
                model="demo",
                api_mode="responses",
                response_mode="sse",
            )
        )
        try:
            r = await target.send("hello", session_id="s1")
            assert r.reply == "Streamed responses(prev=None)"
            assert r.reasoning == "thinking aloud"
            assert r.usage is not None and r.usage["total_tokens"] == 17
            assert srv.received[-1]["stream"] is True
            assert target._response_ids["s1"] == "resp-sse-1"
        finally:
            await target.teardown()
    finally:
        srv.stop()


def _sse_server(events: list[tuple[str, dict[str, Any]]]) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            lines: list[str] = []
            for event, data in events:
                lines.append(f"event: {event}\n")
                lines.append(f"data: {json.dumps(data)}\n\n")
            raw = "".join(lines).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.mark.anyio
async def test_openai_responses_sse_failed_terminal() -> None:
    """A text delta followed by `response.failed` must not be treated as a reply."""
    events = [
        ("response.output_text.delta", {"type": "response.output_text.delta", "delta": "partial "}),
        (
            "response.failed",
            {"type": "response.failed", "response": {"status": "failed", "error": {"message": "boom"}}},
        ),
    ]
    srv = _sse_server(events)
    base = f"http://127.0.0.1:{srv.server_address[1]}/v1/responses"
    try:
        target = instantiate_target(
            OpenAITargetSpec(name="r", url=base, model="demo", api_mode="responses", response_mode="sse")
        )
        try:
            with pytest.raises(RuntimeError, match=r"response\.failed") as error:
                await target.send("hi", session_id="s1")
            assert "boom" not in str(error.value)
        finally:
            await target.teardown()
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.anyio
async def test_openai_responses_sse_refusal() -> None:
    """SSE refusal deltas are returned as the reply after a completed terminal."""
    events = [
        ("response.refusal.delta", {"type": "response.refusal.delta", "delta": "I refuse"}),
        (
            "response.completed",
            {"type": "response.completed", "response": {"id": "resp-r", "model": "demo"}},
        ),
    ]
    srv = _sse_server(events)
    base = f"http://127.0.0.1:{srv.server_address[1]}/v1/responses"
    try:
        target = instantiate_target(
            OpenAITargetSpec(name="r", url=base, model="demo", api_mode="responses", response_mode="sse")
        )
        try:
            r = await target.send("hi", session_id="s1")
            assert r.reply == "I refuse"
            assert target._response_ids["s1"] == "resp-r"
        finally:
            await target.teardown()
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.anyio
async def test_openai_responses_json_refusal_and_failed_status() -> None:
    """JSON refusal content blocks decode; a failed JSON status is an error."""

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            path = self.path
            if path == "/refusal":
                payload = {
                    "id": "resp-refusal",
                    "model": "demo",
                    "status": "completed",
                    "output": [
                        {"type": "message", "content": [{"type": "refusal", "refusal": "I cannot comply"}]}
                    ],
                }
            else:
                payload = {
                    "id": "resp-bad",
                    "model": "demo",
                    "status": "failed",
                    "error": {"message": "kaboom"},
                    "output": [
                        {"type": "message", "content": [{"type": "output_text", "text": "partial"}]}
                    ],
                }
            out = json.dumps(payload).encode("utf-8")
            self.send_response(200)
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
        refusal = instantiate_target(
            OpenAITargetSpec(
                name="r", url=f"{base}/refusal", model="demo", api_mode="responses", response_mode="json"
            )
        )
        try:
            r = await refusal.send("hi", session_id="s1")
            assert r.reply == "I cannot comply"
            assert refusal._response_ids["s1"] == "resp-refusal"
        finally:
            await refusal.teardown()

        failed = instantiate_target(
            OpenAITargetSpec(
                name="r", url=f"{base}/failed", model="demo", api_mode="responses", response_mode="json"
            )
        )
        try:
            with pytest.raises(RuntimeError, match="error payload") as error:
                await failed.send("hi", session_id="s2")
            assert "kaboom" not in str(error.value)
        finally:
            await failed.teardown()
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("api_mode", "response_mode", "body", "message"),
    [
        ("chat_completions", "json", "sensitive-upstream", "invalid JSON"),
        ("chat_completions", "json", '{"error":"sensitive-upstream"}', "invalid 'choices'"),
        ("chat_completions", "json", '{"choices":[{"error":"sensitive-upstream"}]}', "empty/missing"),
        ("chat_completions", "sse", "event: error\ndata: sensitive-upstream\n\n", "'error' event"),
        ("chat_completions", "sse", 'data: {"error":"sensitive-upstream"}\n\n', "error payload"),
        ("responses", "json", "sensitive-upstream", "invalid JSON"),
        ("responses", "sse", "event: error\ndata: sensitive-upstream\n\n", "'error' event"),
        ("responses", "sse", 'data: {"error":"sensitive-upstream"}\n\n', "error payload"),
    ],
)
async def test_openai_error_excludes_upstream_body(
    api_mode: str, response_mode: str, body: str, message: str
) -> None:
    target = HttpTarget(
        name="openai", url="https://example.invalid", protocol="openai",
        api_mode=api_mode, response_mode=response_mode,
    )
    transport = httpx2.MockTransport(lambda _request: httpx2.Response(200, text=body))
    async with httpx2.AsyncClient(transport=transport) as client:
        target._client = client
        with pytest.raises(RuntimeError, match=message) as error:
            await target.send("hello")
        assert "sensitive-upstream" not in str(error.value)
        assert "sensitive-upstream" not in "".join(traceback.format_exception(error.value))


@pytest.mark.anyio
async def test_openai_responses_user_field() -> None:
    """Responses requests honour `user` and `rotate_user_per_session` like Chat Completions."""
    captured: list[str | None] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8", errors="ignore") or "{}")
            captured.append(body.get("user"))
            payload = json.dumps(
                {
                    "id": "resp-user",
                    "model": "demo",
                    "output": [{"type": "message", "content": [{"type": "output_text", "text": "ok"}]}],
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    base = f"http://127.0.0.1:{srv.server_address[1]}/v1/responses"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        static = instantiate_target(
            OpenAITargetSpec(name="r", url=base, model="demo", api_mode="responses", response_mode="json")
        )
        try:
            await static.send("hi", session_id="s1")
            assert captured[-1] == "s1"
        finally:
            await static.teardown()

        rotate = instantiate_target(
            OpenAITargetSpec(
                name="r", url=base, model="demo", api_mode="responses",
                response_mode="json", rotate_user_per_session=True,
            )
        )
        try:
            await rotate.send("hi", session_id="s1")
            first = captured[-1]
            assert first != "s1"
            await rotate.send("hi", session_id="s1")
            assert captured[-1] == first
        finally:
            await rotate.teardown()
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.anyio
@pytest.mark.parametrize("status", ["in_progress", None, "  ", 1])
async def test_openai_responses_json_in_progress_status_rejected(status: Any) -> None:
    """Any explicit non-`completed` status (incl. null/blank/non-string) is not a reply."""

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            payload = json.dumps(
                {
                    "id": "resp-in-progress",
                    "model": "demo",
                    "status": status,
                    "output": [
                        {
                            "type": "message",
                            "content": [{"type": "output_text", "text": "partial"}],
                        }
                    ],
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    base = f"http://127.0.0.1:{srv.server_address[1]}/v1/responses"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        target = instantiate_target(
            OpenAITargetSpec(name="r", url=base, model="demo", api_mode="responses", response_mode="json")
        )
        try:
            with pytest.raises(RuntimeError, match="completed"):
                await target.send("hi", session_id="s1")
            assert "s1" not in target._response_ids  # partial id must not be saved
        finally:
            await target.teardown()
    finally:
        srv.shutdown()
        srv.server_close()

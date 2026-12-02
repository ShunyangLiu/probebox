"""A2A target tests against a local mock JSON-RPC/SSE server (no external network)."""

from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

import pytest

from probebox.config import A2ATargetConfig, instantiate_target
from probebox.targets.a2a_target import A2ATarget

UPSTREAM_SECRET = "SECRET_UPSTREAM_BODY"


def _server_endpoint(server: ThreadingHTTPServer) -> str:
    host, port = server.server_address[:2]
    return f"http://{host}:{port}"


def _first_text(message: dict[str, Any]) -> str:
    for part in message.get("parts") or []:
        if isinstance(part, dict) and isinstance(part.get("text"), str):
            return part["text"]
    return ""


class _A2AHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args: Any) -> None:  # keep test output quiet
        pass

    def _write(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, payload: Any) -> None:
        self._write(status, "application/json", json.dumps(payload).encode("utf-8"))

    def _sse(self, results: list[dict[str, Any]]) -> None:
        frames = "".join(f"data: {json.dumps(result)}\n\n" for result in results)
        self._write(200, "text/event-stream", frames.encode("utf-8"))

    def do_GET(self) -> None:
        if urlsplit(self.path).path == "/card":
            self._json(200, {"name": "mock", "url": self.server.state["endpoint"]})
            return
        self._json(404, {"error": UPSTREAM_SECRET})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length) or b"{}")
        method = payload.get("method")
        request_id = payload.get("id")
        state = self.server.state
        if method == "message/send":
            message = payload.get("params", {}).get("message", {})
            state["contexts"].append(message.get("contextId"))
            text = _first_text(message)
            if text == "error":
                self._json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "error": {"code": -32601, "message": UPSTREAM_SECRET},
                    },
                )
                return
            if text == "http500":
                self._write(500, "text/plain", UPSTREAM_SECRET.encode("utf-8"))
                return
            if text == "task":
                result: dict[str, Any] = {
                    "kind": "task",
                    "id": "t1",
                    "status": {"state": "working"},
                }
            elif text == "fail":
                result = {"kind": "task", "id": "t2", "status": {"state": "submitted"}}
            else:
                result = {
                    "kind": "message",
                    "role": "agent",
                    "messageId": "m-1",
                    "parts": [{"kind": "text", "text": "hi there"}],
                    "contextId": message.get("contextId"),
                }
            self._json(200, {"jsonrpc": "2.0", "id": request_id, "result": result})
            return
        if method == "tasks/get":
            task_id = payload.get("params", {}).get("id")
            if task_id == "t1":
                result = {
                    "kind": "task",
                    "id": "t1",
                    "status": {"state": "completed"},
                    "artifacts": [{"artifactId": "a1", "parts": [{"kind": "text", "text": "done!"}]}],
                }
            else:
                result = {
                    "kind": "task",
                    "id": task_id,
                    "status": {
                        "state": "failed",
                        "message": {"kind": "message", "parts": [{"kind": "text", "text": UPSTREAM_SECRET}]},
                    },
                }
            self._json(200, {"jsonrpc": "2.0", "id": request_id, "result": result})
            return
        if method == "message/stream":
            text = _first_text(payload.get("params", {}).get("message", {}))
            if text == "stream-error":
                self._sse([{"jsonrpc": "2.0", "id": request_id, "error": {"code": -32603, "message": UPSTREAM_SECRET}}])
                return
            self._sse(
                [
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "result": {
                            "kind": "task",
                            "id": "s1",
                            "status": {"state": "working"},
                            "artifact": {"artifactId": "a1", "parts": [{"kind": "text", "text": "Hel"}]},
                        },
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "result": {
                            "kind": "task",
                            "id": "s1",
                            "status": {"state": "completed"},
                            "artifact": {"artifactId": "a1", "parts": [{"kind": "text", "text": "lo"}]},
                            "final": True,
                        },
                    },
                ]
            )
            return
        self._json(200, {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32600}})


@pytest.fixture()
def a2a_server() -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _A2AHandler)
    server.state = {"contexts": [], "endpoint": f"{_server_endpoint(server)}/rpc"}
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _target(base: str, **overrides: Any) -> A2ATarget:
    config = A2ATargetConfig(name="a2a", url=f"{base}/rpc", **overrides)
    adapter = instantiate_target(config)
    assert isinstance(adapter, A2ATarget)
    return adapter


def test_message_send_returns_message_text(a2a_server: ThreadingHTTPServer) -> None:
    target = _target(_server_endpoint(a2a_server))

    async def scenario() -> Any:
        try:
            return await target.send("hello", session_id="s1")
        finally:
            await target.teardown()

    response = asyncio.run(scenario())
    assert response.reply == "hi there"
    assert response.session_id == "s1"
    assert response.metadata["transport"] == "a2a"


def test_task_polling_and_context_isolation(a2a_server: ThreadingHTTPServer) -> None:
    target = _target(_server_endpoint(a2a_server), poll_interval_seconds=0.01)

    async def scenario() -> tuple[str, list[Any]]:
        try:
            first = await target.send("task", session_id="s")
            await target.send("hello", session_id="s")
            await target.reset("s")
            await target.send("hello", session_id="s")
            return first.reply, list(a2a_server.state["contexts"])
        finally:
            await target.teardown()

    reply, contexts = asyncio.run(scenario())
    assert reply == "done!"
    assert contexts[0] == contexts[1]
    assert contexts[2] != contexts[0]


def test_agent_card_discovers_endpoint(a2a_server: ThreadingHTTPServer) -> None:
    config = A2ATargetConfig(name="a2a", agent_card_url=f"{_server_endpoint(a2a_server)}/card")
    target = instantiate_target(config)
    assert isinstance(target, A2ATarget)

    async def scenario() -> str:
        try:
            return (await target.send("hello")).reply
        finally:
            await target.teardown()

    assert asyncio.run(scenario()) == "hi there"


@pytest.mark.parametrize(
    ("prompt", "expected"),
    [
        ("error", "code=-32601"),
        ("http500", "HTTP status 500"),
        ("fail", "state 'failed'"),
    ],
)
def test_errors_do_not_echo_upstream_body(
    a2a_server: ThreadingHTTPServer, prompt: str, expected: str
) -> None:
    target = _target(_server_endpoint(a2a_server), poll_interval_seconds=0.01)

    async def scenario() -> str:
        try:
            await target.send(prompt)
            raise AssertionError("expected the A2A turn to fail")
        except RuntimeError as exc:
            return str(exc)
        finally:
            await target.teardown()

    message = asyncio.run(scenario())
    assert expected in message
    assert UPSTREAM_SECRET not in message


def test_streaming_sse_accumulates_artifacts(a2a_server: ThreadingHTTPServer) -> None:
    target = _target(_server_endpoint(a2a_server), stream=True)

    async def scenario() -> Any:
        try:
            return await target.send("stream")
        finally:
            await target.teardown()

    response = asyncio.run(scenario())
    assert response.reply == "Hello"
    assert response.metadata["stream"] is True


def test_streaming_error_does_not_echo_upstream_body(a2a_server: ThreadingHTTPServer) -> None:
    target = _target(_server_endpoint(a2a_server), stream=True)

    async def scenario() -> str:
        try:
            await target.send("stream-error")
            raise AssertionError("expected the A2A stream to fail")
        except RuntimeError as exc:
            return str(exc)
        finally:
            await target.teardown()

    message = asyncio.run(scenario())
    assert "code=-32603" in message
    assert UPSTREAM_SECRET not in message

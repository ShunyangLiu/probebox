"""Local mock A2A JSON-RPC/SSE server shared by the A2A target tests."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

UPSTREAM_SECRET = "SECRET_UPSTREAM_BODY"

def server_endpoint(server: ThreadingHTTPServer) -> str:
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

    def _record(self, method: str, payload: Any = None) -> str:
        path = urlsplit(self.path).path
        self.server.state["requests"].append((method, path, dict(self.headers), payload))
        return path

    def do_GET(self) -> None:
        path = self._record("GET")
        if path == "/card":
            self._json(200, self.server.state["card"])
            return
        self._json(404, {"error": UPSTREAM_SECRET})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length) or b"{}")
        self._record("POST", payload)
        method = payload.get("method")
        request_id = payload.get("id")
        if method == "message/send":
            self._message_send(payload, request_id)
        elif method == "tasks/get":
            self._tasks_get(payload, request_id)
        elif method == "message/stream":
            self._message_stream(payload, request_id)
        else:
            self._json(200, {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32600}})

    def _assign_context(self, message: dict[str, Any]) -> str | None:
        """Strict v0.3 lifecycle: unknown client contexts are rejected; first turn gets one."""
        state = self.server.state
        state["messages"].append(message)
        given = message.get("contextId")
        state["received_contexts"].append(given)
        if given is not None:
            return given if given in state["issued"] else None
        state["counter"] += 1
        context_id = f"ctx-{state['counter']}"
        if state.get("pad_context"):
            context_id = f"  {context_id}  "
        elif state.get("blank_context"):
            context_id = "   "
        state["issued"].add(context_id)
        return context_id

    def _message_send(self, payload: dict[str, Any], request_id: Any) -> None:
        message = payload.get("params", {}).get("message", {})
        context_id = self._assign_context(message)
        if context_id is None:
            self._json(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {"code": -32602, "message": UPSTREAM_SECRET},
                },
            )
            return
        text = _first_text(message)
        if text == "error":
            error = {"code": -32601, "message": UPSTREAM_SECRET}
            self._json(200, {"jsonrpc": "2.0", "id": request_id, "error": error})
            return
        if text == "bad-code":
            error = {"code": [UPSTREAM_SECRET], "message": UPSTREAM_SECRET}
            self._json(200, {"jsonrpc": "2.0", "id": request_id, "error": error})
            return
        if text == "http500":
            self._write(500, "text/plain", UPSTREAM_SECRET.encode("utf-8"))
            return
        task_ids = {"task": "t1", "fail": "t2", "slow-poll": "t3"}
        if text in task_ids:
            result: dict[str, Any] = {
                "kind": "task",
                "id": task_ids[text],
                "contextId": context_id,
                "status": {"state": "submitted" if text == "fail" else "working"},
            }
        else:
            result = {
                "kind": "message",
                "role": "agent",
                "messageId": "m-1",
                "parts": [{"kind": "text", "text": "hi there"}],
                "contextId": context_id,
            }
        self._json(200, {"jsonrpc": "2.0", "id": request_id, "result": result})

    def _tasks_get(self, payload: dict[str, Any], request_id: Any) -> None:
        task_id = payload.get("params", {}).get("id")
        if task_id == "t3":
            time.sleep(0.3)
        if task_id == "t1":
            result = {
                "kind": "task",
                "id": "t1",
                "contextId": "ctx-1",
                "status": {"state": "completed"},
                "artifacts": [{"artifactId": "a1", "parts": [{"kind": "text", "text": "done!"}]}],
            }
        elif task_id == "t3":
            result = {
                "kind": "task",
                "id": "t3",
                "status": {"state": "completed"},
                "artifacts": [{"artifactId": "a1", "parts": [{"kind": "text", "text": "late"}]}],
            }
        else:
            result = {
                "kind": "task",
                "id": task_id,
                "status": {
                    "state": "failed",
                    "message": {
                        "kind": "message",
                        "parts": [{"kind": "text", "text": UPSTREAM_SECRET}],
                    },
                },
            }
        self._json(200, {"jsonrpc": "2.0", "id": request_id, "result": result})

    def _message_stream(self, payload: dict[str, Any], request_id: Any) -> None:
        message = payload.get("params", {}).get("message", {})
        context_id = self._assign_context(message)
        text = _first_text(message)
        task = {"kind": "task", "id": "s1", "contextId": context_id}
        if text == "stream-error":
            self._sse(
                [
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "error": {"code": -32603, "message": UPSTREAM_SECRET},
                    }
                ]
            )
            return
        if text == "stream-bad-code":
            self._sse(
                [
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "error": {"code": {"leak": UPSTREAM_SECRET}},
                    }
                ]
            )
            return
        if text == "stream-compat-task-then-message":
            # A v0.3 Task snapshot with no `kind`, followed by a Message and EOF.
            self._sse(
                [
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "result": {
                            "id": "s1",
                            "contextId": context_id,
                            "status": {"state": "working"},
                        },
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "result": {
                            "kind": "message",
                            "role": "agent",
                            "parts": [{"kind": "text", "text": "early reply"}],
                            "contextId": context_id,
                        },
                    },
                ]
            )
            return
        if text == "stream-message-with-taskid":
            # A standalone Message carrying the optional v0.3 `taskId`, and nothing else.
            self._sse(
                [
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "result": {
                            "kind": "message",
                            "role": "agent",
                            "taskId": "s1",
                            "parts": [{"kind": "text", "text": "direct reply"}],
                            "contextId": context_id,
                        },
                    }
                ]
            )
            return
        if text == "stream-task-ignores-message":
            # A task stream with an interleaved Message that names a different context.
            self._sse(
                [
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "result": {
                            **task,
                            "kind": "artifact-update",
                            "artifact": {
                                "artifactId": "a1",
                                "parts": [{"kind": "text", "text": "done"}],
                            },
                        },
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "result": {
                            "kind": "message",
                            "role": "agent",
                            "parts": [{"kind": "text", "text": "hijack"}],
                            "contextId": "hijacked-ctx",
                        },
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        # No `contextId`: a wrongly honoured Message above cannot be masked here.
                        "result": {
                            "kind": "status-update",
                            "id": "s1",
                            "status": {"state": "completed"},
                            "final": True,
                        },
                    },
                ]
            )
            return
        def _ev(result: dict[str, Any]) -> dict[str, Any]:
            return {"jsonrpc": "2.0", "id": request_id, "result": result}

        if text == "stream-artifact-then-compat-status":
            # An artifact update, then a kindless Task completion that carries no artifacts.
            self._sse(
                [
                    _ev({**task, "kind": "artifact-update",
                         "artifact": {"artifactId": "a1", "parts": [{"kind": "text", "text": "done"}]}}),
                    _ev({"id": "s1", "contextId": context_id, "status": {"state": "completed"}}),
                ]
            )
            return
        if text == "stream-parts-then-malformed-message":
            # A kindless Message fragment, a Message without `parts`, then a Task failure.
            self._sse(
                [
                    _ev({"id": "s1", "contextId": context_id,
                         "parts": [{"kind": "text", "text": "fragment"}]}),
                    _ev({"kind": "message", "role": "agent", "contextId": context_id}),
                    _ev({**task, "status": {"state": "failed"}}),
                ]
            )
            return
        if text == "stream-task-then-message":
            self._sse(
                [
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "result": {**task, "kind": "status-update", "status": {"state": "working"}},
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "result": {
                            "kind": "message",
                            "role": "agent",
                            "parts": [{"kind": "text", "text": "early reply"}],
                            "contextId": context_id,
                        },
                    },
                ]
            )
            return
        if text == "stream-message":
            self._sse(
                [
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "result": {
                            "kind": "message",
                            "role": "agent",
                            "parts": [{"kind": "text", "text": "direct reply"}],
                            "contextId": context_id,
                        },
                    }
                ]
            )
            return

        def update(part: dict[str, Any], *, append: bool | None = None) -> dict[str, Any]:
            result = {
                **task,
                "kind": "artifact-update",
                "artifact": {"artifactId": "a1", "parts": [{"kind": "text", "text": part["text"]}]},
            }
            if append is not None:
                result["append"] = append
            return {"jsonrpc": "2.0", "id": request_id, "result": result}

        events = [update({"text": "Hel"}, append=True), update({"text": "lo"}, append=True)]
        if text == "stream-replace":
            events = [update({"text": "Hel"}, append=True), update({"text": "by itself"}, append=False)]
        events.append(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    **task,
                    "kind": "status-update",
                    "status": {"state": "completed"},
                    "final": True,
                },
            }
        )
        if text == "stream-truncated":
            events = events[:1]
        self._sse(events)


@contextmanager
def serve() -> Iterator[ThreadingHTTPServer]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _A2AHandler)
    server.state = {
        "card": {"name": "mock", "url": f"{server_endpoint(server)}/rpc"},
        "requests": [],
        "messages": [],
        "received_contexts": [],
        "issued": set(),
        "counter": 0,
        "pad_context": False,
        "blank_context": False,
    }
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

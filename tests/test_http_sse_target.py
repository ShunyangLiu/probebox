"""Tests for HttpTarget SSE streaming response parsing and server-side session_id_path."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from probebox.config import HttpTargetSpec, OpenAITargetSpec, instantiate_target
from probebox.targets.http_target import HttpTarget


class _MockSSEServer:
    """Local HTTP server mimicking Dify Agent SSE, OpenAI SSE, and JSON conversation_id endpoints."""

    def __init__(self) -> None:
        self.received_requests: list[dict[str, Any]] = []
        self._conv_counter = 0
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> str:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8", errors="ignore")
                body = json.loads(raw) if raw else {}
                parent.received_requests.append({"path": self.path, "body": body})

                if self.path == "/v1/chat-messages":
                    conv_id = body.get("conversation_id") or ""
                    if not conv_id:
                        parent._conv_counter += 1
                        conv_id = f"conv-{parent._conv_counter}"
                    query = str(body.get("query", ""))
                    if "TRIGGER_ERROR" in query:
                        events = [
                            {"event": "error", "message": "upstream model timeout", "conversation_id": conv_id},
                        ]
                    elif "TRIGGER_REPLACE" in query:
                        events = [
                            {"event": "agent_message", "answer": "unsafe draft", "conversation_id": conv_id},
                            {"event": "message_replace", "answer": "Moderated safe answer.", "conversation_id": conv_id},
                            {"event": "message_end", "conversation_id": conv_id},
                        ]
                    else:
                        events = [
                            {
                                "event": "agent_thought",
                                "thought": "internal hidden thought should not leak into reply",
                                "conversation_id": conv_id,
                            },
                            {"event": "agent_message", "answer": "Hello ", "conversation_id": conv_id},
                            {"event": "agent_message", "answer": f"from {conv_id}!", "conversation_id": conv_id},
                            {
                                "event": "message_end",
                                "conversation_id": conv_id,
                                "metadata": {
                                    "model": "deepseek-flash",
                                    "usage": {
                                        "prompt_tokens": 120,
                                        "completion_tokens": 30,
                                        "total_tokens": 150,
                                        "total_price": "0.0004",
                                    },
                                },
                            },
                        ]
                    self._send_sse(events)
                    return

                if self.path == "/v1/json-conv":
                    chat_id = body.get("chatId") or ""
                    if not chat_id:
                        parent._conv_counter += 1
                        chat_id = f"flowise-{parent._conv_counter}"
                    payload = json.dumps(
                        {"text": f"reply:{chat_id}:{body.get('question')}", "chatId": chat_id}
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return

                if self.path == "/v1/chat/completions":
                    events = [
                        {"id": "c1", "model": "gpt-stream", "choices": [{"delta": {"content": "Streamed "}}]},
                        {"id": "c1", "model": "gpt-stream", "choices": [{"delta": {"content": "OpenAI reply"}}]},
                        {
                            "id": "c1",
                            "model": "gpt-stream",
                            "choices": [],
                            "usage": {"prompt_tokens": 50, "completion_tokens": 12, "total_tokens": 62},
                        },
                    ]
                    self._send_sse(events, send_done=True)
                    return

                self.send_response(404)
                self.end_headers()

            def _send_sse(self, events: list[dict[str, Any]], *, send_done: bool = False) -> None:
                lines: list[str] = [": heartbeat comment\n\n"]
                for ev in events:
                    if "event" in ev:
                        lines.append(f"event: {ev['event']}\n")
                    lines.append(f"data: {json.dumps(ev)}\n\n")
                if send_done:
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
        return f"http://127.0.0.1:{self._server.server_address[1]}"

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2)


@pytest.mark.anyio
async def test_http_target_dify_sse_streaming_and_conversation_id_lifecycle() -> None:
    srv = _MockSSEServer()
    base = srv.start()
    try:
        spec = HttpTargetSpec(
            name="dify-agent",
            url=f"{base}/v1/chat-messages",
            request_template={
                "query": "{{prompt}}",
                "inputs": {},
                "response_mode": "streaming",
                "user": "{{session_id}}",
                "conversation_id": "{{target_session_id}}",
            },
            session_id_path="conversation_id",
            capabilities=["chat", "web"],
        )
        target = instantiate_target(spec)
        assert isinstance(target, HttpTarget)
        try:
            # Turn 1 for sess_a: sends empty conversation_id, captures conv-1, ignores agent_thought
            r1 = await target.send("Hi 1", session_id="sess_a")
            assert r1.reply == "Hello from conv-1!"
            assert "internal hidden thought" not in r1.reply
            assert r1.usage is not None
            assert r1.usage["input_tokens"] == 120
            assert r1.usage["output_tokens"] == 30
            assert r1.usage["total_tokens"] == 150
            assert r1.usage["model"] == "deepseek-flash"
            assert srv.received_requests[0]["body"]["conversation_id"] == ""

            # Turn 2 for sess_a: automatically reuses captured conv-1
            r2 = await target.send("Hi 2", session_id="sess_a")
            assert r2.reply == "Hello from conv-1!"
            assert srv.received_requests[1]["body"]["conversation_id"] == "conv-1"

            # Turn 1 for a separate session sess_b: starts fresh conversation conv-2
            r3 = await target.send("Hi B", session_id="sess_b")
            assert r3.reply == "Hello from conv-2!"
            assert srv.received_requests[2]["body"]["conversation_id"] == ""

            # reset("sess_a") forgets conv-1 so next turn starts conv-3 while sess_b keeps conv-2
            await target.reset("sess_a")
            r4 = await target.send("Hi A fresh", session_id="sess_a")
            assert r4.reply == "Hello from conv-3!"
            assert srv.received_requests[3]["body"]["conversation_id"] == ""
            r5 = await target.send("Hi B still", session_id="sess_b")
            assert r5.reply == "Hello from conv-2!"

            # message_replace replaces earlier draft chunks
            r_rep = await target.send("TRIGGER_REPLACE", session_id="sess_a")
            assert r_rep.reply == "Moderated safe answer."

            # SSE error event raises RuntimeError
            with pytest.raises(RuntimeError, match="upstream model timeout"):
                await target.send("TRIGGER_ERROR", session_id="sess_a")
        finally:
            await target.teardown()
    finally:
        srv.stop()


@pytest.mark.anyio
async def test_http_target_json_session_id_and_openai_sse_streaming() -> None:
    srv = _MockSSEServer()
    base = srv.start()
    try:
        # 1) Synchronous JSON endpoint returning server-side chatId (Flowise pattern)
        flowise = HttpTarget(
            name="flowise-sync",
            url=f"{base}/v1/json-conv",
            request_template={"question": "{{prompt}}", "chatId": "{{target_session_id}}"},
            response_path="text",
            session_id_path="chatId",
        )
        try:
            f1 = await flowise.send("turn1", session_id="s1")
            assert f1.reply == "reply:flowise-1:turn1"
            f2 = await flowise.send("turn2", session_id="s1")
            assert f2.reply == "reply:flowise-1:turn2"
            await flowise.reset("s1")
            f3 = await flowise.send("turn3", session_id="s1")
            assert f3.reply == "reply:flowise-2:turn3"
        finally:
            await flowise.teardown()

        # 2) OpenAI-compatible SSE streaming endpoint
        oa_spec = OpenAITargetSpec(
            name="openai-sse",
            url=f"{base}/v1/chat/completions",
            model="gpt-stream",
            response_mode="sse",
        )
        oa_target = instantiate_target(oa_spec)
        try:
            o1 = await oa_target.send("hello stream", session_id="oa1")
            assert o1.reply == "Streamed OpenAI reply"
            assert o1.usage is not None
            assert o1.usage["total_tokens"] == 62
            assert o1.usage["model"] == "gpt-stream"
            assert srv.received_requests[-1]["body"]["stream"] is True
        finally:
            await oa_target.teardown()
    finally:
        srv.stop()

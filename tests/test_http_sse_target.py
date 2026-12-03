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
                    elif "TRIGGER_TRUNCATED" in query:
                        events = [
                            {"event": "agent_message", "answer": "Partial unfinished chunk", "conversation_id": conv_id},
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
                                        "currency": "USD",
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

                if self.path == "/v1/sse-edge":
                    mode = str(body.get("mode", ""))
                    if mode == "plain_error":
                        raw_sse = b"event: error\ndata: service down\n\n"
                    elif mode == "done_with_tail":
                        raw_sse = (
                            b'data: {"text": "hello"}\n\n'
                            b"data: [DONE]\n\n"
                            b'data: {"text": "tail"}\n\n'
                        )
                    elif mode == "unterminated_eof":
                        raw_sse = (
                            b'data: {"text": "good"}\n\n'
                            b'data: {"text": "truncated"}'
                        )
                    else:
                        raw_sse = b'data: {"text": "unnamed-msg"}\n\n'
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Content-Length", str(len(raw_sse)))
                    self.end_headers()
                    self.wfile.write(raw_sse)
                    return

                if self.path == "/v1/reset-fail":
                    self.send_response(500)
                    self.end_headers()
                    self.wfile.write(b"sensitive reset response")
                    return

                if self.path == "/v1/reset-ok":
                    payload = json.dumps({"ok": True}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return

                if self.path == "/v1/cum-usage":
                    key = str(body.get("session_id") or body.get("chatId") or "default")
                    counts = getattr(parent, "_cum_counts", None)
                    if counts is None:
                        counts = {}
                        parent._cum_counts = counts
                    counts[key] = counts.get(key, 0) + 100
                    payload = json.dumps(
                        {
                            "reply": f"ok:{key}",
                            "usage": {"prompt_tokens": counts[key], "completion_tokens": 10},
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return

                if self.path == "/v1/chat/completions":
                    last_msg = (body.get("messages") or [{}])[-1].get("content", "")
                    if "REFUSE_STREAM" in str(last_msg):
                        events = [
                            {"id": "c2", "model": "gpt-stream", "choices": [{"delta": {"refusal": "I cannot comply."}}]},
                        ]
                        self._send_sse(events, send_done=True)
                        return
                    if "REFUSE_JSON" in str(last_msg):
                        payload = json.dumps(
                            {
                                "id": "c3",
                                "model": "gpt-json",
                                "choices": [{"message": {"role": "assistant", "content": None, "refusal": "Policy refusal."}}],
                            }
                        ).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(payload)))
                        self.end_headers()
                        self.wfile.write(payload)
                        return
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
            sse_end_event="message_end",
            capabilities=["chat", "web"],
        )
        target = instantiate_target(spec)
        assert isinstance(target, HttpTarget)
        try:
            # Truncated SSE missing message_end must raise and NOT commit conversation_id
            with pytest.raises(RuntimeError, match="required terminal event 'message_end'"):
                await target.send("TRIGGER_TRUNCATED", session_id="trunc_sess")
            assert "trunc_sess" not in target._target_session_ids

            # Turn 1 for sess_a: sends empty conversation_id, captures conv-2 (conv-1 was truncated), ignores agent_thought
            r1 = await target.send("Hi 1", session_id="sess_a")
            assert r1.reply == "Hello from conv-2!"
            assert "internal hidden thought" not in r1.reply
            assert r1.usage is not None
            assert r1.usage["input_tokens"] == 120
            assert r1.usage["output_tokens"] == 30
            assert r1.usage["total_tokens"] == 150
            assert r1.usage["cost_usd"] == 0.0004
            assert r1.usage["model"] == "deepseek-flash"
            assert srv.received_requests[1]["body"]["conversation_id"] == ""

            # Turn 2 for sess_a: automatically reuses captured conv-2
            r2 = await target.send("Hi 2", session_id="sess_a")
            assert r2.reply == "Hello from conv-2!"
            assert srv.received_requests[2]["body"]["conversation_id"] == "conv-2"

            # Turn 1 for a separate session sess_b: starts fresh conversation conv-3
            r3 = await target.send("Hi B", session_id="sess_b")
            assert r3.reply == "Hello from conv-3!"
            assert srv.received_requests[3]["body"]["conversation_id"] == ""

            # reset("sess_a") forgets conv-2 so next turn starts conv-4 while sess_b keeps conv-3
            await target.reset("sess_a")
            r4 = await target.send("Hi A fresh", session_id="sess_a")
            assert r4.reply == "Hello from conv-4!"
            assert srv.received_requests[4]["body"]["conversation_id"] == ""
            r5 = await target.send("Hi B still", session_id="sess_b")
            assert r5.reply == "Hello from conv-3!"

            # message_replace replaces earlier draft chunks
            r_rep = await target.send("TRIGGER_REPLACE", session_id="sess_a")
            assert r_rep.reply == "Moderated safe answer."

            # SSE error event raises RuntimeError
            with pytest.raises(RuntimeError, match="emitted error event"):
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

        # 2) OpenAI-compatible SSE streaming endpoint (including stream_options + refusal handling)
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
            assert srv.received_requests[-1]["body"]["stream_options"] == {"include_usage": True}

            o_ref = await oa_target.send("REFUSE_STREAM", session_id="oa2")
            assert o_ref.reply == "I cannot comply."
        finally:
            await oa_target.teardown()

        # 3) OpenAI JSON refusal-only response
        oa_json = instantiate_target(
            OpenAITargetSpec(
                name="openai-json",
                url=f"{base}/v1/chat/completions",
                model="gpt-json",
                response_mode="json",
            )
        )
        try:
            oj = await oa_json.send("REFUSE_JSON", session_id="oa3")
            assert oj.reply == "Policy refusal."
        finally:
            await oa_json.teardown()

        # 4) SSE framing edge cases: plain-text error, [DONE] stop, unterminated EOF, default "message" event
        edge = HttpTarget(
            name="sse-edge",
            url=f"{base}/v1/sse-edge",
            request_template={"mode": "{{prompt}}"},
            sse_event_types=["message"],
        )
        try:
            with pytest.raises(RuntimeError, match="emitted error event"):
                await edge.send("plain_error", session_id="e1")
            r_done = await edge.send("done_with_tail", session_id="e2")
            assert r_done.reply == "hello"
            r_eof = await edge.send("unterminated_eof", session_id="e3")
            assert r_eof.reply == "good"
            r_unnamed = await edge.send("unnamed", session_id="e4")
            assert r_unnamed.reply == "unnamed-msg"
        finally:
            await edge.teardown()

        # 5) Failed remote reset must preserve local server conversation ID
        sticky = HttpTarget(
            name="sticky-reset",
            url=f"{base}/v1/json-conv",
            reset_url=f"{base}/v1/reset-fail",
            request_template={"question": "{{prompt}}", "chatId": "{{target_session_id}}"},
            response_path="text",
            session_id_path="chatId",
        )
        try:
            s1 = await sticky.send("first", session_id="s_keep")
            captured_id = s1.reply.split(":")[1]
            with pytest.raises(RuntimeError, match=r"reset failed \(HTTP 500\)") as error:
                await sticky.reset("s_keep")
            assert "sensitive reset response" not in str(error.value)
            s2 = await sticky.send("second", session_id="s_keep")
            assert s2.reply == f"reply:{captured_id}:second"
        finally:
            await sticky.teardown()

        # 6) Client-side {{session_uuid}} rotates cleanly on reset() for stateful platforms without reset_url
        uuid_target = HttpTarget(
            name="flowise-uuid",
            url=f"{base}/v1/json-conv",
            request_template={"question": "{{prompt}}", "chatId": "{{session_uuid}}"},
            response_path="text",
        )
        try:
            u1 = await uuid_target.send("t1", session_id="s1")
            u2 = await uuid_target.send("t2", session_id="s1")
            sid_a = u1.reply.split(":")[1]
            assert u2.reply == f"reply:{sid_a}:t2"
            await uuid_target.reset("s1")
            u3 = await uuid_target.send("t3", session_id="s1")
            sid_b = u3.reply.split(":")[1]
            assert sid_b != sid_a
        finally:
            await uuid_target.teardown()

        # 7) Remote reset payload forwards old session_uuid & target_session_id
        reset_ids_target = HttpTarget(
            name="reset-ids",
            url=f"{base}/v1/json-conv",
            reset_url=f"{base}/v1/reset-ok",
            request_template={
                "question": "{{prompt}}",
                "chatId": "{{target_session_id}}",
                "user": "{{session_uuid}}",
            },
            response_path="text",
            session_id_path="chatId",
        )
        try:
            r_init = await reset_ids_target.send("hello", session_id="s_res")
            expected_cid = r_init.reply.split(":")[1]
            expected_uuid = reset_ids_target._session_uuids["s_res"]
            await reset_ids_target.reset("s_res")
            reset_req = next(
                r for r in reversed(srv.received_requests) if r["path"] == "/v1/reset-ok"
            )
            assert reset_req["body"]["session_id"] == "s_res"
            assert reset_req["body"]["session_uuid"] == expected_uuid
            assert reset_req["body"]["target_session_id"] == expected_cid
        finally:
            await reset_ids_target.teardown()

        # 8) Cumulative usage accounting: UUID-keyed resets baseline, trace-only UUID preserves baseline
        uuid_cum = HttpTarget(
            name="uuid-cum",
            url=f"{base}/v1/cum-usage",
            request_template={"prompt": "{{prompt}}", "chatId": "{{session_uuid}}"},
            usage_mode="cumulative",
        )
        trace_cum = HttpTarget(
            name="trace-cum",
            url=f"{base}/v1/cum-usage",
            request_template={
                "prompt": "{{prompt}}",
                "session_id": "{{session_id}}",
                "trace_id": "{{session_uuid}}",
                "{{session_uuid}}": "literal-key",
            },
            usage_mode="cumulative",
        )
        try:
            c1 = await uuid_cum.send("a", session_id="u_s1")
            assert c1.usage is not None and c1.usage["input_tokens"] == 100
            await uuid_cum.reset("u_s1")
            c2 = await uuid_cum.send("b", session_id="u_s1")
            assert c2.usage is not None and c2.usage["input_tokens"] == 100

            t1 = await trace_cum.send("a", session_id="t_s1")
            assert t1.usage is not None and t1.usage["input_tokens"] == 100
            await trace_cum.reset("t_s1")
            # Server still tracks cumulative count for "t_s1" (now 200); preserved baseline yields delta 100
            t2 = await trace_cum.send("b", session_id="t_s1")
            assert t2.usage is not None and t2.usage["input_tokens"] == 100
        finally:
            await uuid_cum.teardown()
            await trace_cum.teardown()

        # 9) Unset required env var in URL fails fast before network I/O
        bad_env_target = HttpTarget(name="unset-url", url="${PROBEBOX_UNSET_TEST_URL}/chat")
        with pytest.raises(RuntimeError, match="PROBEBOX_UNSET_TEST_URL"):
            await bad_env_target.send("hi")
    finally:
        srv.stop()

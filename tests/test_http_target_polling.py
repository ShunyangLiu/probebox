"""Tests for HTTP polling, `${ENV_VAR}` expansion, block extraction, and `[*]` token aggregation."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from probebox.config import HttpTargetSpec, instantiate_target
from probebox.targets.http_target import HttpTarget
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
    """`${ENV_VAR}` in request_template expands, and a missing var raises without leaking values."""
    monkeypatch.setenv("PROBEBOX_TEST_APP_ID", "app-secret-value")
    target = HttpTarget(
        name="env",
        url="http://127.0.0.1:1/chat",
        request_template={"appId": "${PROBEBOX_TEST_APP_ID}", "prompt": "{{prompt}}"},
    )
    assert target.request_template["appId"] == "app-secret-value"
    assert target.request_template["prompt"] == "{{prompt}}"

    monkeypatch.delenv("PROBEBOX_TEST_MISSING", raising=False)
    with pytest.raises(RuntimeError, match="PROBEBOX_TEST_MISSING") as exc_info:
        HttpTarget(
            name="env-missing",
            url="http://127.0.0.1:1/chat",
            request_template={"appId": "${PROBEBOX_TEST_MISSING}"},
        )
    assert "app-secret-value" not in str(exc_info.value)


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

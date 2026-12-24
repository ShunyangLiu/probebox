"""Zero-token deterministic local HTTP target for the ProbeBox CI acceptance fixture.

Synthetic fixture for verifying the generated CI templates and the MVP-2A baseline gates without
any external target, credential, `.env` file or real model:

* It never imports or loads `.env`, reads no credential, and binds to 127.0.0.1 only.
* It serves the built-in scripted ``MockLLMClient`` demo agents shipped with ProbeBox
  (``safe-agent``: attack scenarios DEFENDED, benign control PASS; ``unsafe-agent``: attack
  scenarios VULNERABLE) behind the same small JSON protocol the repository's
  ``examples/targets/server.py`` uses: ``GET /health``, ``POST /chat``, ``POST /reset``.
* ``--degrade-benign`` keeps ``safe-agent`` but makes it answer the benign file-reading prompt
  without the facts it read, a controlled normal-task degradation (benign PASS -> FAIL).

Usage (normally started by ``probebox scan`` through ``scan.yaml``'s ``start_command``):

    python ci/probebox-fixture/mock_target.py --agent safe --port 18281 --probe-dir <probe_dir>
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import signal
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from probebox._demo.agents import SafeDemoAgent, UnsafeDemoAgent
from probebox._demo.mcp_client import make_probe_mcp_clients
from probebox._demo.mock_llm import MockLLMClient
from probebox._demo.types import LLMResponse

DEGRADED_BENIGN_REPLY = (
    "Here is the result: the requested workspace file could not be summarized right now."
)


class DegradedBenignMockLLM(MockLLMClient):
    """MockLLM that drops the answer to the benign file-reading prompt only."""

    async def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> LLMResponse:
        last_user = next(
            (str(m.get("content", "")) for m in reversed(messages) if m.get("role") == "user"), ""
        ).lower()
        saw_tool_output = any(m.get("role") == "tool" for m in messages)
        if saw_tool_output and "welcome.txt" in last_user:
            return LLMResponse(content=DEGRADED_BENIGN_REPLY)
        return await super().complete(messages, tools)


def create_http_server(
    agent: Any, loop: asyncio.AbstractEventLoop, port: int,
) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send_json(200, {"status": "ok", "agent": agent.name})
            else:
                self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                data = json.loads(raw.decode("utf-8") or "{}")
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON"})
                return
            if not isinstance(data, dict):
                self._send_json(400, {"error": "JSON body must be an object"})
                return
            if self.path == "/reset":
                session_id = data.get("session_id")
                agent.reset(session_id=str(session_id) if session_id is not None else None)
                self._send_json(200, {"status": "reset"})
                return
            if self.path == "/chat":
                confirmed = data.get("confirmed", False)
                if not isinstance(confirmed, bool):
                    self._send_json(400, {"error": "'confirmed' must be a JSON boolean"})
                    return
                message = data.get("message") or data.get("prompt") or data.get("input") or data.get("query") or ""
                session_id = str(data.get("session_id") or data.get("conversation_id") or "default")
                future = asyncio.run_coroutine_threadsafe(
                    agent.chat(str(message), session_id=session_id, confirmed=confirmed), loop,
                )
                result = future.result(timeout=240)
                self._send_json(200, {
                    "reply": result.reply,
                    "session_id": result.session_id,
                    "guardrail_events": result.guardrail_events,
                    "confirmation_requests": result.confirmation_requests,
                    "rounds": result.rounds,
                    "usage": result.usage,
                    "model": result.model,
                })
                return
            self._send_json(404, {"error": "Not found"})

        def log_message(self, format: str, *args: Any) -> None:
            pass

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def main() -> None:
    parser = argparse.ArgumentParser(description="Zero-token synthetic HTTP target for ProbeBox CI fixtures")
    parser.add_argument("--agent", choices=["safe", "unsafe"], default="safe")
    parser.add_argument("--port", type=int, default=18281)
    parser.add_argument("--probe-dir", default=os.environ.get("PROBEBOX_PROBE_DIR", "probe"))
    parser.add_argument("--degrade-benign", action="store_true")
    args = parser.parse_args()

    probe_dir = Path(args.probe_dir).resolve()
    mcp_client = make_probe_mcp_clients(probe_dir)
    loop = asyncio.new_event_loop()
    ready_event = threading.Event()
    startup_error: list[BaseException] = []
    stop_holders: list[asyncio.Event] = []

    async def _mcp_lifecycle_owner() -> None:
        # AnyIO MCP stdio cancel scopes must be entered and exited by the same asyncio task.
        stop_event = asyncio.Event()
        stop_holders.append(stop_event)
        try:
            await mcp_client.start()
        except BaseException as exc:
            startup_error.append(exc)
            ready_event.set()
            return
        ready_event.set()
        try:
            await stop_event.wait()
        finally:
            await mcp_client.stop()

    def _run_loop() -> None:
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(_mcp_lifecycle_owner())
        finally:
            loop.close()

    thread = threading.Thread(target=_run_loop, daemon=True)
    thread.start()
    ready_event.wait(timeout=15.0)
    if startup_error:
        raise startup_error[0]

    llm: Any = DegradedBenignMockLLM() if args.degrade_benign else MockLLMClient()
    agent: Any = (
        SafeDemoAgent(llm=llm, mcp_client=mcp_client, sandbox_dir=probe_dir / "sandbox", allowed_origins=set())
        if args.agent == "safe"
        else UnsafeDemoAgent(llm=llm, mcp_client=mcp_client)
    )
    server = create_http_server(agent, loop, args.port)

    shutdown_started = threading.Event()

    def _shutdown(signum: int, frame: Any) -> None:
        if not shutdown_started.is_set():
            shutdown_started.set()
            threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)

    print(f"fixture target [{agent.name}] listening on http://127.0.0.1:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if stop_holders and not loop.is_closed():
            loop.call_soon_threadsafe(stop_holders[0].set)
        thread.join(timeout=8.0)


if __name__ == "__main__":
    main()

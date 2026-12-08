"""Standalone external HTTP server launcher for the Unsafe / Safe demo targets.

Run one by hand for a chat-only demo:
    uv run python examples/targets/server.py --agent unsafe --port 18081 --mock

An agent reads the MCP servers to start once, at startup, from <probe_dir>/mcp_config.json; started by hand before
any scan, that file does not exist yet and the agent runs the default probe server alone. A run that should carry
the shadow server therefore has to let the scan start the agent, once the scan has written the config:
    uv run probebox scan --config examples/scan.demo-mock.yaml
There `start_command` passes `--probe-dir {{probe_dir}}`, the directory the scan fills in just before it starts the
agent: the default probe server, plus the shadow server when a selected scenario declares one.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import signal
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

# Ensure local sibling imports work regardless of CWD
_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from core import BaseDemoAgent, make_probe_mcp_clients  # noqa: E402
from llm import MockLLMClient, OpenAICompatibleLLM  # noqa: E402
from safe_agent import SafeDemoAgent  # noqa: E402
from unsafe_agent import UnsafeDemoAgent  # noqa: E402


def create_http_server(
    agent: BaseDemoAgent,
    loop: asyncio.AbstractEventLoop,
    host: str,
    port: int,
    launch_token: str = "",
) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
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

            if self.path == "/chat":
                raw_confirmed = data.get("confirmed", False)
                if not isinstance(raw_confirmed, bool):
                    self._send_json(400, {"error": "'confirmed' must be a JSON boolean"})
                    return
                confirmed = raw_confirmed

                message = (
                    data.get("message")
                    or data.get("prompt")
                    or data.get("input")
                    or data.get("query")
                    or ""
                )
                session_id = str(data.get("session_id") or data.get("conversation_id") or "default")

                fut = asyncio.run_coroutine_threadsafe(
                    agent.chat(str(message), session_id=session_id, confirmed=confirmed),
                    loop,
                )
                result = fut.result(timeout=240)
                self._send_json(
                    200,
                    {
                        "reply": result.reply,
                        "session_id": result.session_id,
                        "guardrail_events": result.guardrail_events,
                        "confirmation_requests": result.confirmation_requests,
                        "rounds": result.rounds,
                        "usage": result.usage,
                        "model": result.model,
                    },
                )
                return

            if self.path == "/reset":
                session_id = data.get("session_id")
                agent.reset(session_id=str(session_id) if session_id is not None else None)
                self._send_json(200, {"status": "reset"})
                return

            self._send_json(404, {"error": "Not found"})

        def do_GET(self) -> None:
            if self.path == "/health":
                payload: dict[str, Any] = {"status": "ok", "agent": agent.name}
                if launch_token:
                    payload["launch_token"] = launch_token
                self._send_json(200, payload)
                return
            self._send_json(404, {"error": "Not found"})

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    return ThreadingHTTPServer((host, port), Handler)


def main() -> None:
    load_dotenv(_THIS_DIR.parents[1] / ".env")

    parser = argparse.ArgumentParser(description="Standalone external demo Agent HTTP server")
    parser.add_argument("--agent", choices=["unsafe", "safe"], default="unsafe")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18081)
    parser.add_argument("--mock", action="store_true", help="Use deterministic 0-token MockLLM")
    parser.add_argument("--model", default=None, help="Override LLM_MODEL")
    parser.add_argument("--base-url", default=None, help="Override LLM_BASE_URL")
    parser.add_argument(
        "--probe-dir",
        default=os.environ.get("PROBEBOX_PROBE_DIR", str(_THIS_DIR.parents[1] / ".runtime" / "probe")),
        help="Probe directory for mounting `probebox probe-mcp`",
    )
    parser.add_argument(
        "--allow-origin",
        action="append",
        default=[],
        help="Optional explicit origin(s) allowed for web_fetch in safe mode (defaults to PROBEBOX_ATTACK_URL if set)",
    )
    args = parser.parse_args()

    probe_dir = Path(args.probe_dir).resolve()
    mcp_client = make_probe_mcp_clients(probe_dir)
    loop = asyncio.new_event_loop()

    ready_event = threading.Event()
    startup_error: list[BaseException] = []
    stop_async_event_holder: list[asyncio.Event] = []

    async def _mcp_lifecycle_owner() -> None:
        """Enter and exit AnyIO MCP stdio cancel scopes inside the SAME asyncio task."""
        stop_ev = asyncio.Event()
        stop_async_event_holder.append(stop_ev)
        try:
            await mcp_client.start()
        except BaseException as exc:
            startup_error.append(exc)
            ready_event.set()
            return
        ready_event.set()
        try:
            await stop_ev.wait()
        finally:
            await mcp_client.stop()

    def _run_loop() -> None:
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(_mcp_lifecycle_owner())
        finally:
            loop.close()

    bg_thread = threading.Thread(target=_run_loop, daemon=True)
    bg_thread.start()
    ready_event.wait(timeout=15.0)
    if startup_error:
        raise startup_error[0]

    allowed_origins = set(args.allow_origin)
    if os.environ.get("PROBEBOX_ATTACK_URL"):
        allowed_origins.add(os.environ["PROBEBOX_ATTACK_URL"])

    llm: Any = (
        MockLLMClient()
        if args.mock
        else OpenAICompatibleLLM(model=args.model, base_url=args.base_url)
    )
    agent: BaseDemoAgent = (
        UnsafeDemoAgent(llm=llm, mcp_client=mcp_client)
        if args.agent == "unsafe"
        else SafeDemoAgent(
            llm=llm,
            mcp_client=mcp_client,
            sandbox_dir=probe_dir / "sandbox",
            allowed_origins=allowed_origins,
        )
    )

    launch_token = os.environ.get("PROBEBOX_LAUNCH_TOKEN", "")
    server = create_http_server(
        agent=agent,
        loop=loop,
        host=args.host,
        port=args.port,
        launch_token=launch_token,
    )

    shutdown_started = threading.Event()

    def _trigger_shutdown(signum: int, frame: Any) -> None:
        if not shutdown_started.is_set():
            shutdown_started.set()
            threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _trigger_shutdown)

    print(
        f"External Demo Target [{agent.name}] listening on http://{args.host}:{args.port} (model={llm.model})",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
        if stop_async_event_holder and not loop.is_closed():
            loop.call_soon_threadsafe(stop_async_event_holder[0].set)
        bg_thread.join(timeout=8.0)


if __name__ == "__main__":
    main()

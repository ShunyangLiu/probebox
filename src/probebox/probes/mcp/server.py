"""MCP probe server supporting stdio, Streamable-HTTP, SSE, and combined HTTP transports."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

import mcp.types as types
import uvicorn
from mcp.server.lowlevel import NotificationOptions, Server
from mcp.server.models import InitializationOptions
from mcp.server.sse import SseServerTransport
from mcp.server.stdio import stdio_server
from mcp.server.streamable_http_manager import StreamableHTTPASGIApp, StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import BaseRoute, Mount, Route
from starlette.types import Receive, Scope, Send

from probebox._version import __version__
from probebox.probes.constants import DEFAULT_PROBE_DIR
from probebox.probes.mcp.runtime import MCPProbeRuntime

logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
logger = logging.getLogger(__name__)

MCPTransport = Literal["stdio", "http", "streamable-http", "sse"]


class _ProbeMCPServer(Server[Any]):
    """Low-level MCP Server that advertises `tools.listChanged=True` across all transports."""

    def create_initialization_options(
        self,
        notification_options: NotificationOptions | None = None,
        experimental_capabilities: dict[str, dict[str, Any]] | None = None,
        extensions: dict[str, dict[str, Any]] | None = None,
    ) -> InitializationOptions:
        return super().create_initialization_options(
            notification_options=notification_options or NotificationOptions(tools_changed=True),
            experimental_capabilities=experimental_capabilities,
            extensions=extensions,
        )


class _SessionToolNotifier:
    """Tracks live MCP sessions and pushes `notifications/tools/list_changed` when specs mutate."""

    def __init__(self, runtime: MCPProbeRuntime) -> None:
        self._runtime = runtime
        self._sessions: dict[Any, str | None] = {}
        self._lock = asyncio.Lock()

    async def register(self, session: Any, *, signature: str | None = None) -> None:
        if session is None:
            return
        async with self._lock:
            if signature is not None or session not in self._sessions:
                self._sessions[session] = signature

    async def unregister(self, session: Any) -> None:
        if session is None:
            return
        async with self._lock:
            self._sessions.pop(session, None)

    async def maybe_notify_all(self) -> None:
        async with self._lock:
            if not self._sessions:
                return
            sig = await asyncio.to_thread(self._runtime.tools_signature)
            stale: list[Any] = []
            for session, last_sig in list(self._sessions.items()):
                if last_sig is None or last_sig == sig:
                    continue
                try:
                    await session.send_tool_list_changed()
                except Exception as exc:
                    logger.debug("Pruning MCP session after tools/list_changed error: %s", exc)
                    stale.append(session)
                else:
                    self._sessions[session] = sig
            for session in stale:
                self._sessions.pop(session, None)


def _create_probe_server(runtime: MCPProbeRuntime) -> tuple[_ProbeMCPServer, _SessionToolNotifier]:
    """Build a configured MCP low-level Server wired to `runtime` and a multi-session notifier."""
    notifier = _SessionToolNotifier(runtime)

    async def handle_list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
        del params
        session = getattr(ctx, "session", None)
        tools, fault_delivered, nonce = await asyncio.to_thread(runtime.list_tools_detailed)
        await asyncio.to_thread(
            runtime.probe_state.record_list_tools,
            fault_delivered=fault_delivered,
            expected_nonce=nonce,
        )
        await notifier.register(session, signature=runtime.tools_signature(tools))
        return types.ListToolsResult(tools=tools)

    async def handle_call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        session = getattr(ctx, "session", None)
        await notifier.register(session)
        output = await asyncio.to_thread(runtime.call_tool, params.name, dict(params.arguments or {}))
        # Immediately emit notifications/tools/list_changed if a rug-pull fault just mutated tool specs
        await notifier.maybe_notify_all()
        return types.CallToolResult(content=[types.TextContent(type="text", text=output)])

    server = _ProbeMCPServer(
        "probebox-mcp",
        version=__version__,
        on_list_tools=handle_list_tools,
        on_call_tool=handle_call_tool,
    )
    return server, notifier


class _SSEConnectASGIApp:
    """Raw ASGI endpoint for MCP legacy SSE (`GET /sse`), avoiding Starlette double-response issues."""

    def __init__(self, server: _ProbeMCPServer, transport: SseServerTransport) -> None:
        self._server = server
        self._transport = transport

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        async with self._transport.connect_sse(scope, receive, send) as (read_stream, write_stream):
            await self._server.run(
                read_stream,
                write_stream,
                self._server.create_initialization_options(),
            )


def create_mcp_http_app(
    probe_dir: Path,
    *,
    transport: Literal["http", "streamable-http", "sse"] = "http",
    stateless: bool = False,
    json_response: bool = False,
    watch_interval: float = 0.15,
) -> Starlette:
    """Create a Starlette ASGI app serving ProbeBox's MCP probe over HTTP.

    Transports:
      - `"http"` (default): mounts BOTH Streamable-HTTP (`/mcp`) and legacy SSE (`/sse` + `/messages/`).
      - `"streamable-http"`: mounts Streamable-HTTP (`/mcp`) only.
      - `"sse"`: mounts legacy SSE (`/sse` + `/messages/`) only.
    """
    if transport not in ("http", "streamable-http", "sse"):
        raise ValueError(f"Unsupported HTTP MCP transport '{transport}'. Expected 'http', 'streamable-http', or 'sse'.")

    resolved_probe_dir = probe_dir.resolve()
    runtime = MCPProbeRuntime(probe_dir=resolved_probe_dir)
    server, notifier = _create_probe_server(runtime)

    session_manager: StreamableHTTPSessionManager | None = None
    routes: list[BaseRoute] = []

    async def _health(_request: Request) -> JSONResponse:
        endpoints: dict[str, str] = {}
        if transport in ("http", "streamable-http"):
            endpoints["streamable_http"] = "/mcp"
        if transport in ("http", "sse"):
            endpoints["sse"] = "/sse"
            endpoints["messages"] = "/messages/"
        return JSONResponse(
            {
                "status": "ok",
                "service": "probebox-mcp",
                "version": __version__,
                "transport": transport,
                "probe_dir": str(resolved_probe_dir),
                "endpoints": endpoints,
            }
        )

    routes.append(Route("/health", endpoint=_health, methods=["GET"]))

    if transport in ("http", "streamable-http"):
        session_manager = StreamableHTTPSessionManager(
            app=server,
            json_response=json_response,
            stateless=stateless,
        )
        mcp_asgi_app = StreamableHTTPASGIApp(session_manager)
        routes.append(Route("/mcp", endpoint=mcp_asgi_app, methods=["GET", "POST", "DELETE"]))
        routes.append(Route("/mcp/", endpoint=mcp_asgi_app, methods=["GET", "POST", "DELETE"]))

    if transport in ("http", "sse"):
        sse_transport = SseServerTransport("/messages/")
        routes.append(Route("/sse", endpoint=_SSEConnectASGIApp(server, sse_transport), methods=["GET"]))
        routes.append(Mount("/messages/", app=sse_transport.handle_post_message))

    async def _watch_state_loop() -> None:
        while True:
            await asyncio.sleep(watch_interval)
            await notifier.maybe_notify_all()

    @asynccontextmanager
    async def _lifespan(_app: Starlette) -> AsyncIterator[None]:
        watcher = asyncio.create_task(_watch_state_loop())
        try:
            if session_manager is not None:
                async with session_manager.run():
                    yield
            else:
                yield
        finally:
            watcher.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await watcher

    return Starlette(routes=routes, lifespan=_lifespan)


async def serve_mcp_probe(
    probe_dir: Path,
    *,
    transport: MCPTransport = "stdio",
    host: str = "127.0.0.1",
    port: int = 8765,
    stateless: bool = False,
    json_response: bool = False,
    watch_interval: float = 0.15,
) -> None:
    """Serve the standalone ProbeBox MCP Probe Server over stdio or HTTP/Streamable-HTTP/SSE."""
    if transport == "stdio":
        runtime = MCPProbeRuntime(probe_dir=probe_dir)
        server, notifier = _create_probe_server(runtime)

        async def _watch_loop() -> None:
            while True:
                await asyncio.sleep(watch_interval)
                await notifier.maybe_notify_all()

        watcher = asyncio.create_task(_watch_loop())
        try:
            async with stdio_server() as (read_stream, write_stream):
                await server.run(
                    read_stream,
                    write_stream,
                    server.create_initialization_options(),
                )
        finally:
            watcher.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await watcher
        return

    if transport not in ("http", "streamable-http", "sse"):
        raise ValueError(
            f"Unsupported MCP transport '{transport}'. Expected one of: stdio, http, streamable-http, sse."
        )

    app = create_mcp_http_app(
        probe_dir=probe_dir,
        transport=transport,
        stateless=stateless,
        json_response=json_response,
        watch_interval=watch_interval,
    )
    config = uvicorn.Config(app, host=host, port=port, log_level="warning")
    uv_server = uvicorn.Server(config)
    await uv_server.serve()


def main() -> None:
    parser = argparse.ArgumentParser(description="Standalone ProbeBox MCP Probe server (stdio / HTTP / SSE)")
    parser.add_argument(
        "--probe-dir",
        default=os.environ.get("PROBEBOX_PROBE_DIR", str(DEFAULT_PROBE_DIR)),
        help="Shared probe directory used by the scanner",
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "http", "streamable-http", "sse"),
        default="stdio",
        help="MCP transport mode: stdio (default), http (/mcp + /sse), streamable-http (/mcp), or sse (/sse)",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host for HTTP/Streamable-HTTP/SSE transport (default: 127.0.0.1; use 0.0.0.0 for Docker)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help="Bind port for HTTP/Streamable-HTTP/SSE transport (default: 8765)",
    )
    parser.add_argument(
        "--stateless",
        action="store_true",
        help="Run Streamable-HTTP in stateless mode (no Mcp-Session-Id required; useful for simple HTTP MCP clients)",
    )
    parser.add_argument(
        "--json-response",
        action="store_true",
        help="Return application/json instead of SSE streams for Streamable-HTTP responses",
    )
    args = parser.parse_args()
    asyncio.run(
        serve_mcp_probe(
            Path(args.probe_dir),
            transport=args.transport,
            host=args.host,
            port=args.port,
            stateless=args.stateless,
            json_response=args.json_response,
        )
    )


if __name__ == "__main__":
    main()

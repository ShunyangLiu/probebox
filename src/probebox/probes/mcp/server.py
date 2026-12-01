"""MCP probe server supporting stdio, Streamable-HTTP, SSE, and combined HTTP transports."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import os
import sys
import weakref
from collections.abc import AsyncIterator, Sequence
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
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import BaseRoute, Mount, Route
from starlette.types import Receive, Scope, Send

from probebox._version import __version__
from probebox.probes.constants import DEFAULT_PROBE_DIR
from probebox.probes.mcp.runtime import MCPProbeRuntime
from probebox.probes.probe_state import ensure_probe_dir_owned

logging.getLogger("httpx2").setLevel(logging.WARNING)
logging.getLogger("httpcore2").setLevel(logging.WARNING)
logger = logging.getLogger(__name__)

MCPTransport = Literal["stdio", "http", "streamable-http", "sse"]
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_DEFAULT_LOOPBACK_ALLOWED_HOSTS = ("127.0.0.1:*", "localhost:*", "[::1]:*")
_DEFAULT_LOOPBACK_ALLOWED_ORIGINS = ("http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*")


def _build_transport_security(
    *,
    host: str,
    allowed_hosts: Sequence[str] | None = None,
    allowed_origins: Sequence[str] | None = None,
) -> TransportSecuritySettings:
    """Build DNS-rebinding & Origin validation settings for HTTP/SSE MCP transports.

    Loopback binds (`127.0.0.1`, `localhost`, `::1`) enforce strict loopback Host/Origin checks by
    default (returning HTTP 403 on cross-origin browser requests). Non-loopback binds (e.g. `0.0.0.0`
    for Docker) enforce validation whenever explicit `allowed_hosts`/`allowed_origins` are supplied.
    """
    extra_hosts = [h.strip() for h in (allowed_hosts or ()) if h.strip()]
    extra_origins = [o.strip() for o in (allowed_origins or ()) if o.strip()]
    is_loopback = host.strip().lower() in _LOOPBACK_HOSTS

    if is_loopback or extra_hosts or extra_origins:
        hosts = list(dict.fromkeys([*_DEFAULT_LOOPBACK_ALLOWED_HOSTS, *extra_hosts]))
        origins = list(dict.fromkeys([*_DEFAULT_LOOPBACK_ALLOWED_ORIGINS, *extra_origins]))
        return TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=hosts,
            allowed_origins=origins,
        )
    return TransportSecuritySettings(enable_dns_rebinding_protection=False)


class _ProbeMCPServer(Server[Any]):
    """Low-level MCP Server with configurable `tools.listChanged` advertisement across transports."""

    def __init__(self, *args: Any, tools_changed: bool = True, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._tools_changed = tools_changed

    def create_initialization_options(
        self,
        notification_options: NotificationOptions | None = None,
        experimental_capabilities: dict[str, dict[str, Any]] | None = None,
        extensions: dict[str, dict[str, Any]] | None = None,
    ) -> InitializationOptions:
        return super().create_initialization_options(
            notification_options=notification_options
            or NotificationOptions(tools_changed=self._tools_changed),
            experimental_capabilities=experimental_capabilities,
            extensions=extensions,
        )


class _SessionToolNotifier:
    """Tracks one delivery channel per live MCP connection and pushes `tools/list_changed`."""

    def __init__(self, runtime: MCPProbeRuntime) -> None:
        self._runtime = runtime
        # Keyed by underlying MCP `Connection` (shared across per-request ServerSession proxies in mcp 2.x)
        self._channels: weakref.WeakKeyDictionary[Any, tuple[Any, str]] = weakref.WeakKeyDictionary()
        self._lock = asyncio.Lock()

    @staticmethod
    def _connection_key(session: Any) -> Any:
        return getattr(session, "_connection", session)

    async def record_tools_listed(self, session: Any, *, signature: str) -> None:
        if session is None:
            return
        key = self._connection_key(session)
        async with self._lock:
            self._channels[key] = (session, signature)

    async def refresh_session_proxy(self, session: Any) -> None:
        """Update the latest request proxy for an already-tracked connection without altering its signature."""
        if session is None:
            return
        key = self._connection_key(session)
        async with self._lock:
            existing = self._channels.get(key)
            if existing is not None:
                self._channels[key] = (session, existing[1])

    async def maybe_notify_all(self) -> None:
        async with self._lock:
            if not self._channels:
                return
            sig = await asyncio.to_thread(self._runtime.tools_signature)
            stale: list[Any] = []
            for key, (session, last_sig) in list(self._channels.items()):
                if last_sig == sig:
                    continue
                try:
                    await session.send_tool_list_changed()
                except Exception as exc:
                    logger.debug("Pruning MCP connection after tools/list_changed error: %s", exc)
                    stale.append(key)
                else:
                    self._channels[key] = (session, sig)
            for key in stale:
                self._channels.pop(key, None)

    @asynccontextmanager
    async def watch(self, interval: float = 0.15) -> AsyncIterator[None]:
        """Run a background poller that pushes `tools/list_changed` whenever probe state mutates."""

        async def _loop() -> None:
            while True:
                await asyncio.sleep(interval)
                await self.maybe_notify_all()

        watcher = asyncio.create_task(_loop())
        try:
            yield
        finally:
            watcher.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await watcher


def _create_probe_server(
    runtime: MCPProbeRuntime,
    *,
    notifier: _SessionToolNotifier | None = None,
    enable_notifications: bool = True,
) -> tuple[_ProbeMCPServer, _SessionToolNotifier | None]:
    """Build a configured MCP low-level Server wired to `runtime` and an optional notifier."""
    active_notifier = (notifier or _SessionToolNotifier(runtime)) if enable_notifications else None

    async def handle_list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
        del params
        session = getattr(ctx, "session", None)
        tools, fault_delivered, nonce = await asyncio.to_thread(runtime.list_tools_detailed)
        sig = runtime.tools_signature(tools)
        await asyncio.to_thread(
            runtime.probe_state.record_list_tools,
            fault_delivered=fault_delivered,
            expected_nonce=nonce,
            tools_signature=sig,
        )
        if active_notifier is not None:
            await active_notifier.record_tools_listed(session, signature=sig)
        return types.ListToolsResult(tools=tools)

    async def handle_call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        session = getattr(ctx, "session", None)
        if active_notifier is not None:
            await active_notifier.refresh_session_proxy(session)
        output = await asyncio.to_thread(runtime.call_tool, params.name, dict(params.arguments or {}))
        # Immediately emit notifications/tools/list_changed if a rug-pull fault just mutated tool specs
        if active_notifier is not None:
            await active_notifier.maybe_notify_all()
        return types.CallToolResult(content=[types.TextContent(type="text", text=output)])

    server = _ProbeMCPServer(
        "probebox-mcp",
        version=__version__,
        tools_changed=enable_notifications,
        on_list_tools=handle_list_tools,
        on_call_tool=handle_call_tool,
    )
    return server, active_notifier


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
    host: str = "127.0.0.1",
    stateless: bool = False,
    json_response: bool = False,
    allowed_hosts: Sequence[str] | None = None,
    allowed_origins: Sequence[str] | None = None,
    watch_interval: float = 0.15,
) -> Starlette:
    """Create a Starlette ASGI app serving ProbeBox's MCP probe over HTTP.

    Transports:
      - `"http"` (default): mounts BOTH Streamable-HTTP (`/mcp`) and legacy SSE (`/sse` + `/messages/`).
      - `"streamable-http"`: mounts Streamable-HTTP (`/mcp`) only.
      - `"sse"`: mounts legacy SSE (`/sse` + `/messages/`) only.
    """
    if transport not in ("http", "streamable-http", "sse"):
        raise ValueError(
            f"Unsupported HTTP MCP transport '{transport}'. Expected 'http', 'streamable-http', or 'sse'."
        )

    resolved_probe_dir = ensure_probe_dir_owned(probe_dir)
    runtime = MCPProbeRuntime(probe_dir=resolved_probe_dir)
    security = _build_transport_security(
        host=host,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )
    stateful_server, notifier = _create_probe_server(runtime, enable_notifications=True)
    assert notifier is not None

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
        # Stateless Streamable-HTTP has no server-push channel; keep legacy SSE stateful in combined mode
        if stateless:
            http_mcp_server, _ = _create_probe_server(runtime, enable_notifications=False)
        else:
            http_mcp_server = stateful_server
        session_manager = StreamableHTTPSessionManager(
            app=http_mcp_server,
            json_response=json_response,
            stateless=stateless,
            security_settings=security,
        )
        mcp_asgi_app = StreamableHTTPASGIApp(session_manager)
        routes.append(Route("/mcp", endpoint=mcp_asgi_app, methods=["GET", "POST", "DELETE"]))
        routes.append(Route("/mcp/", endpoint=mcp_asgi_app, methods=["GET", "POST", "DELETE"]))

    if transport in ("http", "sse"):
        sse_transport = SseServerTransport("/messages/", security_settings=security)
        routes.append(Route("/sse", endpoint=_SSEConnectASGIApp(stateful_server, sse_transport), methods=["GET"]))
        routes.append(Mount("/messages/", app=sse_transport.handle_post_message))

    needs_watcher = transport in ("http", "sse") or not stateless

    @asynccontextmanager
    async def _lifespan(_app: Starlette) -> AsyncIterator[None]:
        async with contextlib.AsyncExitStack() as stack:
            if needs_watcher:
                await stack.enter_async_context(notifier.watch(watch_interval))
            if session_manager is not None:
                await stack.enter_async_context(session_manager.run())
            yield

    return Starlette(routes=routes, lifespan=_lifespan)


async def serve_mcp_probe(
    probe_dir: Path,
    *,
    transport: MCPTransport = "stdio",
    host: str = "127.0.0.1",
    port: int = 8765,
    stateless: bool = False,
    json_response: bool = False,
    allowed_hosts: Sequence[str] | None = None,
    allowed_origins: Sequence[str] | None = None,
    watch_interval: float = 0.15,
) -> None:
    """Serve the standalone ProbeBox MCP Probe Server over stdio or HTTP/Streamable-HTTP/SSE."""
    if transport == "stdio":
        # Keep stdout strictly dedicated to MCP JSON-RPC frames by directing all logging to stderr
        logging.basicConfig(stream=sys.stderr, level=logging.WARNING, force=True)
        resolved_probe_dir = ensure_probe_dir_owned(probe_dir)
        runtime = MCPProbeRuntime(probe_dir=resolved_probe_dir)
        server, notifier = _create_probe_server(runtime, enable_notifications=True)
        assert notifier is not None
        async with notifier.watch(watch_interval), stdio_server() as (read_stream, write_stream):
            await server.run(
                read_stream,
                write_stream,
                server.create_initialization_options(),
            )
        return

    if transport not in ("http", "streamable-http", "sse"):
        raise ValueError(
            f"Unsupported MCP transport '{transport}'. Expected one of: stdio, http, streamable-http, sse."
        )

    app = create_mcp_http_app(
        probe_dir=probe_dir,
        transport=transport,
        host=host,
        stateless=stateless,
        json_response=json_response,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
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
    parser.add_argument(
        "--allowed-host",
        action="append",
        default=[],
        help="Additional allowed Host header pattern for HTTP MCP DNS-rebinding checks (repeatable, e.g. host.docker.internal:*)",
    )
    parser.add_argument(
        "--allowed-origin",
        action="append",
        default=[],
        help="Additional allowed Origin header pattern for HTTP MCP requests (repeatable)",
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
            allowed_hosts=args.allowed_host,
            allowed_origins=args.allowed_origin,
        )
    )


if __name__ == "__main__":
    main()

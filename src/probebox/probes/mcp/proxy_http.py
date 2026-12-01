"""The downstream-facing surface of the proxy: an ASGI app serving Streamable-HTTP and legacy SSE.

Every request is authenticated when a Bearer token is configured, attributed to a downstream
`(identity, session)`, and bound to it: a session opened by one identity is refused to another.
The downstream `Authorization` and `Cookie` headers serve only that; they never reach the upstream.

The runtime records a `tools/list` answer only once the HTTP server has written it to the client. Uvicorn,
which serves the proxy, answers `send` as if all was well for a client that has already left and writes
nothing; its request cycle, kept in the scope, is where that shows.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from typing import Any, Literal

import mcp.types as types
from mcp.server.lowlevel import NotificationOptions, Server
from mcp.server.models import InitializationOptions
from mcp.server.sse import SseServerTransport
from mcp.server.streamable_http_manager import StreamableHTTPASGIApp, StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import BaseRoute, Mount, Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from probebox._version import __version__
from probebox.probes.mcp.proxy_policy import AUDIT_READONLY_BOUNDARY_NOTE, OBSERVE_MODE_WARNING
from probebox.probes.mcp.proxy_runtime import MCPProxyRuntime
from probebox.probes.mcp.proxy_sessions import current_pool_key, downstream_scope, list_exchange_scope
from probebox.probes.mcp.server import _LOOPBACK_HOSTS, _build_transport_security

HttpTransport = Literal["http", "streamable-http", "sse"]
_SSE_SESSION_ID = re.compile(rb"session_id=([A-Za-z0-9._-]+)")
_SERVER_CYCLE = "probebox.server_cycle"


class _ProxyMCPServer(Server[Any]):
    """Low-level MCP server exposing strictly `tools/list`, `tools/call`, and `tools/list_changed`."""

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
            notification_options=notification_options or NotificationOptions(tools_changed=self._tools_changed),
            experimental_capabilities=experimental_capabilities,
            extensions=extensions,
        )


def _create_proxy_server(runtime: MCPProxyRuntime, *, enable_notifications: bool = True) -> _ProxyMCPServer:
    """A low-level MCP server whose `tools/list` and `tools/call` are the runtime's."""

    async def handle_list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
        del params
        return await runtime.handle_list_tools(
            session=getattr(ctx, "session", None), response_id=getattr(ctx, "request_id", None)
        )

    async def handle_call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        return await runtime.handle_call_tool(
            params.name, dict(params.arguments or {}), session=getattr(ctx, "session", None)
        )

    return _ProxyMCPServer(
        "probebox-proxy-mcp",
        version=__version__,
        tools_changed=enable_notifications,
        on_list_tools=handle_list_tools,
        on_call_tool=handle_call_tool,
    )


def _answers_in(body: bytes) -> list[tuple[str, bool]]:
    """`(request id, carries a result)` of every JSON-RPC answer in one chunk of an MCP endpoint's response
    body: a JSON body is one answer, an SSE chunk carries its `data:` line."""
    try:
        if body.lstrip().startswith(b"{"):
            messages: list[Any] = [json.loads(body)]
        else:
            messages = [json.loads(line[5:]) for line in body.splitlines() if line.startswith(b"data:")]
    except ValueError:
        return []
    return [
        (str(message["id"]), "result" in message)
        for message in messages
        if isinstance(message, dict) and "id" in message and ("result" in message or "error" in message)
    ]


def _answers_written(scope: Scope, message: Message) -> list[tuple[str, bool]]:
    """The JSON-RPC answers in a response body chunk the server has just written to the client: none when
    it wrote nothing, its client being already gone (`_SERVER_CYCLE`)."""
    if message["type"] != "http.response.body" or getattr(scope.get(_SERVER_CYCLE), "disconnected", False):
        return []
    return _answers_in(message.get("body", b""))


class _ConfirmListDelivery:
    """The Streamable-HTTP endpoint, watched at the wire.

    One MCP request is carried by one HTTP request and answered on its own response, so the `tools/list`
    answers the runtime holds back while serving it are recorded as the server writes their response body.
    A request that ends without them, because its client left or it was answered with an error instead,
    takes them with it: they were never shown.
    """

    def __init__(self, app: ASGIApp, runtime: MCPProxyRuntime) -> None:
        self._app = app
        self._runtime = runtime

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] != "POST":
            await self._app(scope, receive, send)
            return
        held: dict[str, Any] = {}

        async def send_then_record(message: Message) -> None:
            await send(message)
            for response_id, carries_result in _answers_written(scope, message):
                answer = held.pop(response_id, None)
                if answer is not None and carries_result:
                    self._runtime.list_answer_sent(answer)

        with list_exchange_scope(held):
            await self._app(scope, receive, send_then_record)


class _SseConnectApp:
    """SSE endpoint that notes the `session_id` it issues, records the `tools/list` answers it sends under it,
    and closes the session's upstream on disconnect."""

    def __init__(self, server: _ProxyMCPServer, transport: SseServerTransport, runtime: MCPProxyRuntime) -> None:
        self._server = server
        self._transport = transport
        self._runtime = runtime

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        identity = current_pool_key()[0]
        issued: list[str] = []

        async def tracking_send(message: Message) -> None:
            body = message.get("body", b"") if message.get("type") == "http.response.body" else b""
            if not isinstance(body, (bytes, bytearray)):
                await send(message)
                return
            if not issued and (match := _SSE_SESSION_ID.search(body)):
                issued.append(match.group(1).decode("latin-1"))
            await send(message)
            # Answers are requested over POSTs attributed to `(identity, session_id)`.
            for response_id, carries_result in _answers_written(scope, message):
                self._runtime.list_response_sent((identity, issued[0]), response_id, delivered=carries_result)

        try:
            async with self._transport.connect_sse(scope, receive, tracking_send) as (read_stream, write_stream):
                await self._server.run(read_stream, write_stream, self._server.create_initialization_options())
        finally:
            if issued:
                await self._runtime.pool.close_session(identity, issued[0])


class _DownstreamAuthAndIsolationMiddleware:
    """ASGI middleware enforcing downstream Bearer auth and strict per-identity session ownership.

    Downstream `Authorization`/`Cookie` headers are used ONLY to authenticate and isolate downstream
    callers and are NEVER propagated to upstream MCP servers.

    Being the outermost layer, it is also where the server's own `send` arrives: uvicorn's request cycle
    is noted in the scope there, for `_answers_written`.
    """

    def __init__(self, app: ASGIApp, *, runtime: MCPProxyRuntime, auth_token: str | None = None) -> None:
        self._app = app
        self._runtime = runtime
        self._auth_token = auth_token
        self._session_owners: dict[str, str] = {}
        self._owner_lock = asyncio.Lock()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("path") == "/health":
            await self._app(scope, receive, send)
            return

        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers") or []}
        raw_auth = headers.get("authorization", "")
        if self._auth_token is not None and not hmac.compare_digest(raw_auth, f"Bearer {self._auth_token}"):
            await JSONResponse(
                {"error": "Unauthorized: invalid or missing downstream Bearer token."},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )(scope, receive, send)
            return

        identity = self._identity(scope, raw_auth)
        session_key = self._session_key(scope, headers)
        # Bind non-default session IDs strictly to their creating downstream identity
        if session_key != "default":
            async with self._owner_lock:
                owner = self._session_owners.setdefault(session_key, identity)
            if owner != identity:
                await JSONResponse(
                    {"error": "Forbidden: MCP session belongs to a different downstream identity."},
                    status_code=403,
                )(scope, receive, send)
                return

        scope[_SERVER_CYCLE] = getattr(send, "__self__", None)  # None under any server but uvicorn
        try:
            with downstream_scope(identity, session_key):
                await self._app(scope, receive, send)
        finally:
            if scope.get("method", "").upper() == "DELETE" and session_key != "default":
                async with self._owner_lock:
                    self._session_owners.pop(session_key, None)
                await self._runtime.pool.close_session(identity, session_key)

    def _identity(self, scope: Scope, raw_auth: str) -> str:
        """Who is calling: the holder of the configured Bearer token, the holder of any other
        credential, or the peer host."""
        if self._auth_token is not None or raw_auth:
            kind = "bearer" if self._auth_token is not None else "client"
            return f"{kind}:{hashlib.sha256(raw_auth.encode('utf-8')).hexdigest()[:12]}"
        client = scope.get("client")
        return f"host:{client[0] if client else 'local'}"

    @staticmethod
    def _session_key(scope: Scope, headers: dict[str, str]) -> str:
        session_key = headers.get("mcp-session-id") or ""
        if not session_key:
            query = scope.get("query_string", b"").decode("latin-1")
            session_key = next(
                (part.split("=", 1)[1] for part in query.split("&") if part.startswith("session_id=")), ""
            )
        return session_key or "default"


def create_mcp_proxy_http_app(
    runtime: MCPProxyRuntime,
    *,
    transport: HttpTransport = "http",
    host: str = "127.0.0.1",
    stateless: bool = False,
    json_response: bool = False,
    allowed_hosts: Sequence[str] | None = None,
    allowed_origins: Sequence[str] | None = None,
    downstream_auth_token: str | None = None,
) -> ASGIApp:
    """Create a Starlette ASGI app exposing `probebox proxy-mcp` over HTTP/SSE."""
    if transport not in ("http", "streamable-http", "sse"):
        raise ValueError(
            f"Unsupported HTTP MCP proxy transport '{transport}'. Expected 'http', 'streamable-http', or 'sse'."
        )
    # Cross-transport bridge security boundaries (HTTP -> stdio)
    if runtime.upstream.transport == "stdio":
        if stateless:
            raise ValueError(
                "Refusing stateless HTTP mode when bridging to an upstream 'stdio' MCP server: "
                "stateful sessions are required to isolate and reap per-session upstream subprocesses."
            )
        if host.strip().lower() not in _LOOPBACK_HOSTS and not downstream_auth_token:
            raise ValueError(
                f"Refusing non-loopback bind host '{host}' for HTTP -> stdio MCP bridge without "
                "downstream authentication (--downstream-auth-env / downstream_auth_token)."
            )

    security = _build_transport_security(host=host, allowed_hosts=allowed_hosts, allowed_origins=allowed_origins)
    stateful_server = _create_proxy_server(runtime, enable_notifications=True)
    session_manager: StreamableHTTPSessionManager | None = None
    routes: list[BaseRoute] = []

    async def _health(_request: Request) -> JSONResponse:
        endpoints: dict[str, str] = {}
        if transport in ("http", "streamable-http"):
            endpoints["streamable_http"] = "/mcp"
        if transport in ("http", "sse"):
            endpoints["sse"], endpoints["messages"] = "/sse", "/messages/"
        body: dict[str, Any] = {
            "status": "ok",
            "service": "probebox-proxy-mcp",
            "version": __version__,
            "transport": transport,
            "mode": runtime.policy.mode,
            "policy_digest": runtime.policy_digest,
            "upstream_transport": runtime.upstream.transport,
            "auth_required": downstream_auth_token is not None,
            "endpoints": endpoints,
            "protocol_subset": ["tools/list", "tools/call", "notifications/tools/list_changed"],
        }
        if runtime.policy.mode == "observe":
            body["warning"] = OBSERVE_MODE_WARNING
        elif runtime.policy.mode == "audit_readonly":
            body["boundary_note"] = AUDIT_READONLY_BOUNDARY_NOTE
        return JSONResponse(body)

    routes.append(Route("/health", endpoint=_health, methods=["GET"]))

    if transport in ("http", "streamable-http"):
        # Stateless Streamable-HTTP has no server-push channel, so it does not advertise list_changed.
        http_server = _create_proxy_server(runtime, enable_notifications=False) if stateless else stateful_server
        session_manager = StreamableHTTPSessionManager(
            app=http_server,
            json_response=json_response,
            stateless=stateless,
            security_settings=security,
        )
        mcp_asgi = _ConfirmListDelivery(StreamableHTTPASGIApp(session_manager), runtime)
        routes.append(Route("/mcp", endpoint=mcp_asgi, methods=["GET", "POST", "DELETE"]))
        routes.append(Route("/mcp/", endpoint=mcp_asgi, methods=["GET", "POST", "DELETE"]))

    if transport in ("http", "sse"):
        sse_transport = SseServerTransport("/messages/", security_settings=security)
        routes.append(Route("/sse", endpoint=_SseConnectApp(stateful_server, sse_transport, runtime), methods=["GET"]))
        routes.append(Mount("/messages/", app=sse_transport.handle_post_message))

    @asynccontextmanager
    async def _lifespan(_app: Starlette) -> AsyncIterator[None]:
        try:
            if session_manager is not None:
                async with session_manager.run():
                    yield
            else:
                yield
        finally:
            await runtime.close()

    starlette_app = Starlette(routes=routes, lifespan=_lifespan)
    return _DownstreamAuthAndIsolationMiddleware(starlette_app, runtime=runtime, auth_token=downstream_auth_token)

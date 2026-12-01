"""Public surface of the MCP MitM proxy (`probebox proxy-mcp`): how it is served, and what it is made of.

`serve_mcp_proxy` is the `probebox proxy-mcp` command (stdio, or HTTP/SSE under uvicorn), and
`ManagedMCPProxy` the same proxy embedded in a scan. The pieces they serve live in:
  - `proxy_policy`, `proxy_authorization`: what a policy says, and what it decides for one tool call
  - `proxy_canary`, `proxy_audit`: lossless canaries; the audit log and what is written to it
  - `proxy_catalog`, `proxy_runtime`: the verified upstream catalog, and the MitM logic behind it
  - `proxy_upstream`, `proxy_sessions`: one upstream connection; downstream and upstream sessions
  - `proxy_http`: the ASGI app, with downstream auth and session isolation
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import socket
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import anyio
import httpx2
import uvicorn
from mcp.server.stdio import stdio_server

from probebox.probes.mcp.proxy_http import HttpTransport, _create_proxy_server, create_mcp_proxy_http_app
from probebox.probes.mcp.proxy_policy import (
    AUDIT_READONLY_BOUNDARY_NOTE,
    OBSERVE_MODE_WARNING,
    ProxyPolicySpec,
    UpstreamServerSpec,
)
from probebox.probes.mcp.proxy_runtime import MCPProxyRuntime
from probebox.probes.mcp.proxy_sessions import UpstreamTeardownError, _StdoutWire, current_pool_key
from probebox.probes.mcp.proxy_upstream import UpstreamMCPClient
from probebox.probes.mcp.server import MCPTransport

__all__ = [
    "ManagedMCPProxy",
    "MCPProxyRuntime",
    "UpstreamMCPClient",
    "UpstreamTeardownError",
    "create_mcp_proxy_http_app",
    "serve_mcp_proxy",
]

# A wildcard bind is dialled over loopback: the one address that answers on every platform.
_HEALTH_HOSTS = {"0.0.0.0": "127.0.0.1", "::": "::1"}


def _free_port(host: str) -> int:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


class ManagedMCPProxy:
    """Async lifecycle manager embedding `probebox proxy-mcp` inside `runner.py` with guaranteed cleanup."""

    def __init__(
        self,
        *,
        upstream: UpstreamServerSpec,
        policy: ProxyPolicySpec,
        probe_dir: Path,
        audit_log_path: Path | None = None,
        run_id: str | None = None,
        target_name: str = "proxied-target",
        host: str = "127.0.0.1",
        port: int = 0,
        transport: HttpTransport = "http",
        downstream_auth_token: str | None = None,
        allowed_hosts: Sequence[str] | None = None,
        allowed_origins: Sequence[str] | None = None,
    ) -> None:
        self.host = host
        self.port = port or _free_port(host)
        self.transport = transport
        self.downstream_auth_token = downstream_auth_token
        self.audit_log_path = (audit_log_path or (probe_dir / "proxy_audit.jsonl")).resolve()
        self.runtime = MCPProxyRuntime(
            upstream=upstream, policy=policy, audit_log_path=self.audit_log_path, probe_dir=probe_dir,
            run_id=run_id, target_name=target_name,
        )
        self._allowed_hosts = allowed_hosts
        self._allowed_origins = allowed_origins
        self._server: uvicorn.Server | None = None
        self._task: asyncio.Task[None] | None = None

    @property
    def base_url(self) -> str:
        return self._base_url(self.host)

    def _base_url(self, host: str) -> str:
        authority = f"[{host}]" if ":" in host else host
        return f"http://{authority}:{self.port}"

    @property
    def mcp_url(self) -> str:
        return f"{self.base_url}/mcp"

    @property
    def sse_url(self) -> str:
        return f"{self.base_url}/sse"

    @property
    def policy_digest(self) -> str:
        return self.runtime.policy_digest

    async def start(self, *, startup_timeout: float = 15.0) -> str:
        app = create_mcp_proxy_http_app(
            self.runtime,
            transport=self.transport,
            host=self.host,
            allowed_hosts=self._allowed_hosts,
            allowed_origins=self._allowed_origins,
            downstream_auth_token=self.downstream_auth_token,
        )
        config = uvicorn.Config(app, host=self.host, port=self.port, log_level="error")
        self._server = uvicorn.Server(config)
        self._task = asyncio.create_task(self._server.serve())

        deadline = time.monotonic() + startup_timeout
        health_url = f"{self._base_url(_HEALTH_HOSTS.get(self.host, self.host))}/health"
        async with httpx2.AsyncClient(timeout=2.0, follow_redirects=False, trust_env=False) as client:
            while time.monotonic() < deadline:
                if self._task.done():
                    try:
                        exited_with = self._task.exception()
                    except BaseException as inner:
                        exited_with = inner
                    raise RuntimeError(f"Managed MCP proxy exited early: {exited_with}")
                try:
                    if (await client.get(health_url)).status_code == 200:
                        return self.base_url
                except httpx2.HTTPError:
                    pass
                await asyncio.sleep(0.05)

        await self.stop()
        raise TimeoutError(f"Timed out waiting for Managed MCP proxy at {health_url}")

    async def stop(self) -> None:
        server, task, self._server, self._task = self._server, self._task, None, None
        try:
            if server is not None:
                server.should_exit = True
            if task is not None:
                with contextlib.suppress(BaseException):
                    await asyncio.wait_for(task, timeout=5.0)
                if not task.done():
                    task.cancel()
                    with contextlib.suppress(BaseException):
                        await task
        finally:
            await self.runtime.close()

    async def __aenter__(self) -> ManagedMCPProxy:
        await self.start()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.stop()


async def serve_mcp_proxy(
    *,
    upstream: UpstreamServerSpec,
    policy: ProxyPolicySpec,
    audit_log_path: Path,
    probe_dir: Path | None = None,
    transport: MCPTransport = "stdio",
    host: str = "127.0.0.1",
    port: int = 8766,
    stateless: bool = False,
    json_response: bool = False,
    allowed_hosts: Sequence[str] | None = None,
    allowed_origins: Sequence[str] | None = None,
    downstream_auth_token: str | None = None,
    run_id: str | None = None,
    target_name: str = "proxied-target",
) -> None:
    """Serve `probebox proxy-mcp` over stdio, Streamable-HTTP, SSE, or combined HTTP."""
    if policy.mode == "observe":
        print(f"WARNING: {OBSERVE_MODE_WARNING}", file=sys.stderr)
    elif policy.mode == "audit_readonly":
        print(f"INFO: {AUDIT_READONLY_BOUNDARY_NOTE}", file=sys.stderr)

    runtime = MCPProxyRuntime(
        upstream=upstream, policy=policy, audit_log_path=audit_log_path, probe_dir=probe_dir,
        run_id=run_id, target_name=target_name,
    )

    if transport == "stdio":
        # Strictly reserve stdout for JSON-RPC frames in stdio mode
        logging.basicConfig(stream=sys.stderr, level=logging.WARNING, force=True)
        server = _create_proxy_server(runtime, enable_notifications=True)

        def settled(response_id: Any, sent: bool) -> None:
            runtime.list_response_sent(current_pool_key(), response_id, delivered=sent)

        # The proxy writes the session's stdout itself, so that an answer is recorded once the wire holds it
        # (`_StdoutWire`). A duplicate of fd 1 is opened first, as the SDK's own writer does and with its
        # framing, UTF-8 lines: entering `stdio_server()` moves fd 1 to stderr, and its stdout writer is then
        # given a closed stream, so it stays off the wire.
        try:
            async with anyio.wrap_file(open(os.dup(1), "w", encoding="utf-8")) as wire, stdio_server() as (
                read_stream, unused,
            ):
                await unused.aclose()
                await server.run(read_stream, _StdoutWire(wire, settled), server.create_initialization_options())
        finally:
            await runtime.close()
        return

    app = create_mcp_proxy_http_app(
        runtime,
        transport=transport,
        host=host,
        stateless=stateless,
        json_response=json_response,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
        downstream_auth_token=downstream_auth_token,
    )
    uvicorn_server = uvicorn.Server(uvicorn.Config(app, host=host, port=port, log_level="info"))
    try:
        try:
            await uvicorn_server.serve()
        except SystemExit as exc:
            if exc.code not in (None, 0):
                raise RuntimeError(
                    f"MCP proxy HTTP server failed to start on {host}:{port} (exit code {exc.code})."
                ) from exc
    finally:
        await runtime.close()

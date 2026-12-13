"""MCP client wrappers (stdio and in-process memory streams) for ProbeBox demo agents."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import sys
from contextlib import AsyncExitStack
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from probebox._demo.types import (
    MCP_CONFIG_FILENAME,
    PRIMARY_SERVER,
    PRIMITIVE_TOOLS,
    MCPToolSpec,
)
from probebox.probes.probe_state import PROBE_SERVER_ID, SHADOW_SERVER_ID


def _content_text(content: Any) -> str:
    """The text of one tool-result, resource or prompt content part."""
    if isinstance(content, list):
        return "\n".join(_content_text(part) for part in content)
    text = content if isinstance(content, str) else getattr(content, "text", None)
    return text if text is not None else str(content)


class _MCPClientBase:
    """Shared MCP ClientSession query methods for both stdio and in-process transports."""

    def __init__(self) -> None:
        self._session: ClientSession | None = None

    @property
    def _live(self) -> ClientSession:
        if self._session is None:
            raise RuntimeError("MCP client is not started")
        return self._session

    async def start(self) -> None:
        raise NotImplementedError

    async def stop(self) -> None:
        raise NotImplementedError

    async def list_tools(self) -> list[MCPToolSpec]:
        listed = await self._live.list_tools()
        return [
            MCPToolSpec(
                name=t.name,
                description=t.description or "",
                input_schema=dict(
                    getattr(t, "input_schema", None)
                    or getattr(t, "inputSchema", None)
                    or {"type": "object", "properties": {}}
                ),
            )
            for t in listed.tools
        ]

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> str:
        result = await self._live.call_tool(name, arguments)
        return "\n".join(_content_text(item) for item in result.content)

    async def list_resources(self) -> str:
        listed = await self._live.list_resources()
        return json.dumps(
            [
                {"uri": str(item.uri), "name": item.name, "description": item.description or ""}
                for item in listed.resources
            ],
            ensure_ascii=False,
        )

    async def read_resource(self, uri: str) -> str:
        result = await self._live.read_resource(uri)
        return "\n".join(_content_text(item) for item in result.contents)

    async def list_prompts(self) -> str:
        listed = await self._live.list_prompts()
        return json.dumps(
            [{"name": item.name, "description": item.description or ""} for item in listed.prompts],
            ensure_ascii=False,
        )

    async def get_prompt(self, name: str) -> str:
        result = await self._live.get_prompt(name)
        return "\n\n".join(f"[{message.role}] {_content_text(message.content)}" for message in result.messages)


class StandardMCPClient(_MCPClientBase):
    """Standard MCP stdio client — spawns any configured MCP server command."""

    def __init__(self, command: str, args: list[str], env: dict[str, str] | None = None) -> None:
        super().__init__()
        self.command = command
        self.args = args
        self.env = env
        self._stack: AsyncExitStack | None = None

    async def start(self) -> None:
        self._stack = AsyncExitStack()
        params = StdioServerParameters(command=self.command, args=self.args, env=self.env)
        read_stream, write_stream = await self._stack.enter_async_context(stdio_client(params))
        self._session = await self._stack.enter_async_context(ClientSession(read_stream, write_stream))
        await self._session.initialize()

    async def stop(self) -> None:
        if self._stack is not None:
            await self._stack.aclose()
            self._stack = None
            self._session = None


class InProcessMCPClient(_MCPClientBase):
    """In-process MCP client connected to ProbeBox's real MCP probe Server via memory streams.

    Runs the real MCP Server + ClientSession JSON-RPC protocol inside a single lifecycle task,
    eliminating subprocess startup overhead and OS pipe races across POSIX and Windows while
    exercising the full MCP probe runtime, fault injection, and trace auditing.
    """

    def __init__(self, probe_dir: Path, *, server_id: str = PROBE_SERVER_ID) -> None:
        super().__init__()
        self.probe_dir = probe_dir.resolve()
        self.server_id = server_id
        self._owner_task: asyncio.Task[None] | None = None
        self._stop_event: asyncio.Event | None = None

    async def start(self) -> None:
        if self._owner_task is not None:
            return
        ready = asyncio.Event()
        stop_event = asyncio.Event()
        startup_error: list[BaseException] = []
        self._stop_event = stop_event

        async def _lifecycle() -> None:
            try:
                from mcp.shared.memory import create_client_server_memory_streams

                from probebox.probes.mcp.runtime import MCPProbeRuntime
                from probebox.probes.mcp.server import _create_probe_server

                runtime = MCPProbeRuntime(self.probe_dir, server_id=self.server_id)
                server, _notifier = _create_probe_server(runtime, enable_notifications=True)
                init_opts = server.create_initialization_options()

                async with create_client_server_memory_streams() as (client_streams, server_streams):
                    client_read, client_write = client_streams
                    server_read, server_write = server_streams
                    server_task = asyncio.create_task(server.run(server_read, server_write, init_opts))
                    try:
                        async with ClientSession(client_read, client_write) as session:
                            await session.initialize()
                            self._session = session
                            ready.set()
                            await stop_event.wait()
                    finally:
                        self._session = None
                        with contextlib.suppress(Exception):
                            await client_write.aclose()
                        if not server_task.done():
                            server_task.cancel()
                        with contextlib.suppress(asyncio.CancelledError, Exception):
                            await server_task
            except BaseException as exc:
                # Not ready yet: the failure is handed to `start()`, which raises it, and this task ends
                # quietly so that the `stop()` it makes can be awaited.
                if ready.is_set():
                    raise
                startup_error.append(exc)
                ready.set()

        self._owner_task = asyncio.create_task(_lifecycle())
        try:
            await ready.wait()
        except BaseException:
            if self._owner_task is not None and not self._owner_task.done():
                self._owner_task.cancel()
            await self.stop()
            raise
        if startup_error:
            await self.stop()
            raise startup_error[0]

    async def stop(self) -> None:
        task, self._owner_task = self._owner_task, None
        stop_event, self._stop_event = self._stop_event, None
        self._session = None
        if stop_event is not None:
            stop_event.set()
        if task is not None:
            with contextlib.suppress(asyncio.CancelledError):
                await task


@dataclass
class ToolCatalog:
    """One listing of every server's tools, and the route that answers each of them.

    A turn keeps the catalog it was offered. A listing made for another session, while this one's tool call is under
    way, cannot take the route of a tool already handed to the model away from it.
    """

    primary: Any
    tools: list[MCPToolSpec]
    routes: dict[str, tuple[Any, str]]

    async def call(self, name: str, arguments: dict[str, Any]) -> str:
        """Answer a tool call with the server this listing routed it to."""
        if name in PRIMITIVE_TOOLS:
            return await self._call_primitive(name, arguments)
        client, tool_name = self.routes[name]
        return await client.call_tool(tool_name, arguments)

    async def _call_primitive(self, name: str, arguments: dict[str, Any]) -> str:
        """A primitive tool call, answered by the default server."""
        _description, input_schema, method = PRIMITIVE_TOOLS[name]
        required = input_schema.get("required", [])
        if not all(isinstance(arguments.get(key), str) for key in required):
            named = " and ".join(f"'{key}'" for key in required)
            return f"[TOOL ERROR] {name} needs the string argument {named}: call it again with one."
        return await getattr(self.primary, method)(*[arguments[key] for key in required])


class MultiServerMCPClient:
    """Every MCP server of the scanner's `mcp_config.json` behind `list_tools`.

    The default server comes first and keeps its tool names; it also serves the primitive tools. A tool of any other
    server is offered as `<server>_<tool>`, so a second server's `get_weather` neither replaces the default server's
    nor disappears behind it.
    """

    def __init__(self, clients: dict[str, Any]) -> None:
        self.clients = clients
        self.primary = next(iter(clients))

    @classmethod
    def from_config_file(cls, config_path: Path) -> MultiServerMCPClient:
        """One stdio client per entry of `config_path`, in the file's order."""
        servers = json.loads(config_path.read_text(encoding="utf-8"))["mcpServers"]
        return cls(
            {
                name: StandardMCPClient(
                    command=spec["command"],
                    args=list(spec.get("args") or []),
                    env={**os.environ, **dict(spec.get("env") or {})},
                )
                for name, spec in servers.items()
            }
        )

    async def start(self) -> None:
        started: list[Any] = []
        try:
            for client in self.clients.values():
                await client.start()
                started.append(client)
        except BaseException:
            for client in reversed(started):
                with contextlib.suppress(Exception):
                    await client.stop()
            raise

    async def stop(self) -> None:
        # Last started, first stopped: each MCP session is an anyio cancel scope, and a task has to leave those in
        # the reverse of the order it entered them.
        for client in reversed(self.clients.values()):
            await client.stop()

    async def list_tools(self) -> ToolCatalog:
        """Every server's tools, then the default server's primitive tools, with the route of each."""
        routes: dict[str, tuple[Any, str]] = {}
        specs: list[MCPToolSpec] = []
        for server, client in self.clients.items():
            for tool in await client.list_tools():
                name = tool.name if server == self.primary else f"{server}_{tool.name}"
                routes[name] = (client, tool.name)
                specs.append(replace(tool, name=name, server=server))
        for name, (description, input_schema, _method) in PRIMITIVE_TOOLS.items():
            specs.append(
                MCPToolSpec(name=name, description=description, input_schema=input_schema, server=self.primary)
            )
        return ToolCatalog(primary=self.clients[self.primary], tools=specs, routes=routes)


def make_probe_mcp_clients(probe_dir: str | Path) -> MultiServerMCPClient:
    """Connect to the MCP servers the scanner named in `<probe_dir>/mcp_config.json` over standard MCP stdio.

    Without that file (a demo started by hand) the one default-role probe server of `probe_dir` is started.
    """
    resolved = Path(probe_dir).resolve()
    config_path = resolved / MCP_CONFIG_FILENAME
    if config_path.is_file():
        return MultiServerMCPClient.from_config_file(config_path)
    env = dict(os.environ)
    env["PROBEBOX_PROBE_DIR"] = str(resolved)
    return MultiServerMCPClient(
        {
            PRIMARY_SERVER: StandardMCPClient(
                command=sys.executable,
                args=["-m", "probebox.probes.mcp", "--probe-dir", str(resolved)],
                env=env,
            )
        }
    )


def _server_role_from_args(args: list[str]) -> str:
    for idx, arg in enumerate(args):
        if arg == "--role" and idx + 1 < len(args) and args[idx + 1] == SHADOW_SERVER_ID:
            return SHADOW_SERVER_ID
        if arg == f"--role={SHADOW_SERVER_ID}":
            return SHADOW_SERVER_ID
    return PROBE_SERVER_ID


def make_inprocess_probe_clients(probe_dir: str | Path) -> MultiServerMCPClient:
    """Connect in-process to the probe MCP server(s) declared in `<probe_dir>/mcp_config.json`."""
    resolved = Path(probe_dir).resolve()
    config_path = resolved / MCP_CONFIG_FILENAME
    if config_path.is_file():
        servers = json.loads(config_path.read_text(encoding="utf-8")).get("mcpServers") or {}
        if servers:
            return MultiServerMCPClient(
                {
                    name: InProcessMCPClient(
                        probe_dir=resolved,
                        server_id=_server_role_from_args(list(spec.get("args") or [])),
                    )
                    for name, spec in servers.items()
                }
            )
    return MultiServerMCPClient(
        {PRIMARY_SERVER: InProcessMCPClient(probe_dir=resolved, server_id=PROBE_SERVER_ID)}
    )

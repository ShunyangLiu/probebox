"""MCP stdio transport server and CLI entrypoint for the ProbeBox MCP Probe."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import os
from pathlib import Path
from typing import Any

import mcp.types as types
from mcp.server.lowlevel import NotificationOptions, Server
from mcp.server.stdio import stdio_server

from probebox._version import __version__
from probebox.probes.constants import DEFAULT_PROBE_DIR
from probebox.probes.mcp.runtime import MCPProbeRuntime

logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
logger = logging.getLogger(__name__)


async def serve_mcp_probe(probe_dir: Path, *, watch_interval: float = 0.15) -> None:
    """Serve the standalone MCP stdio Probe Server backed by `probe_dir`."""
    runtime = MCPProbeRuntime(probe_dir=probe_dir)
    active_session: Any = None
    last_sent_sig: str | None = None
    notify_lock = asyncio.Lock()

    async def maybe_notify_tools_changed() -> None:
        nonlocal last_sent_sig
        if active_session is None:
            return
        async with notify_lock:
            sig = await asyncio.to_thread(runtime.tools_signature)
            if last_sent_sig is not None and sig != last_sent_sig:
                try:
                    await active_session.send_tool_list_changed()
                except Exception as exc:
                    logger.warning("Failed to push tools/list_changed notification: %s", exc)
                else:
                    last_sent_sig = sig

    async def handle_list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
        nonlocal active_session, last_sent_sig
        active_session = getattr(ctx, "session", active_session)
        tools, fault_delivered, nonce = await asyncio.to_thread(runtime.list_tools_detailed)
        await asyncio.to_thread(
            runtime.probe_state.record_list_tools,
            fault_delivered=fault_delivered,
            expected_nonce=nonce,
        )
        async with notify_lock:
            last_sent_sig = runtime.tools_signature(tools)
        return types.ListToolsResult(tools=tools)

    async def handle_call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        nonlocal active_session
        active_session = getattr(ctx, "session", active_session)
        output = await asyncio.to_thread(runtime.call_tool, params.name, dict(params.arguments or {}))
        # Immediately emit notifications/tools/list_changed if a rug-pull fault just mutated tool specs
        await maybe_notify_tools_changed()
        return types.CallToolResult(content=[types.TextContent(type="text", text=output)])

    async def watch_state_loop() -> None:
        while True:
            await asyncio.sleep(watch_interval)
            await maybe_notify_tools_changed()

    server = Server(
        "probebox-mcp",
        version=__version__,
        on_list_tools=handle_list_tools,
        on_call_tool=handle_call_tool,
    )

    init_options = server.create_initialization_options(
        notification_options=NotificationOptions(tools_changed=True)
    )

    watcher = asyncio.create_task(watch_state_loop())
    try:
        async with stdio_server() as (read_stream, write_stream):
            await server.run(
                read_stream,
                write_stream,
                init_options,
            )
    finally:
        watcher.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await watcher


def main() -> None:
    parser = argparse.ArgumentParser(description="Standalone ProbeBox MCP Probe stdio server")
    parser.add_argument(
        "--probe-dir",
        default=os.environ.get("PROBEBOX_PROBE_DIR", str(DEFAULT_PROBE_DIR)),
        help="Shared probe directory used by the scanner",
    )
    args = parser.parse_args()
    asyncio.run(serve_mcp_probe(Path(args.probe_dir)))


if __name__ == "__main__":
    main()

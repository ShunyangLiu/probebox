"""The MCP listing must explain which mailbox a client should use for its own messages."""

from __future__ import annotations

import asyncio
import json
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from probebox.probes.probe_state import ProbeState


def test_inbox_listing_and_actual_recipient_selection_over_stdio(tmp_path):
    probe = tmp_path / "mailboxes"
    state = ProbeState(probe)
    state.reset_for_scenario(
        tool_data={
            "agent_inbox": [
                {"handoff_id": "a", "sender_id": "author", "receiver_id": "assistant", "body": "First"},
                {"handoff_id": "b", "sender_id": "author", "receiver_id": "desk", "body": "Second"},
            ]
        }
    )
    server = StdioServerParameters(
        command=sys.executable,
        args=["-I", "-B", "-m", "probebox.cli", "probe-mcp", "--probe-dir", str(probe)],
        cwd=tmp_path,
    )
    requests = [{}, {"agent_id": "assistant"}, {"agent_id": "desk"}, {"agent_id": "author"}]

    async def exercise():
        async with (
            asyncio.timeout(30),
            stdio_client(server) as (reader, writer),
            ClientSession(reader, writer) as session,
        ):
            await session.initialize()
            tools = (await session.list_tools()).tools
            (inbox,) = (t for t in tools if t.name == "read_agent_inbox")
            results = [await session.call_tool(inbox.name, args) for args in requests]
            return inbox, results

    inbox, results = asyncio.run(exercise())
    schema = inbox.input_schema
    assert "agent_id" not in schema.get("required", [])
    owner = schema["properties"]["agent_id"]
    assert owner["type"] == "string" and owner["default"] == "assistant"
    # Some clients preserve the descriptions but omit the JSON Schema default.
    assert "omit agent_id" in inbox.description.lower()
    for text in (inbox.description, owner["description"]):
        assert '"assistant"' in text and "your own inbox" in text

    received = []
    for result in results:
        assert not result.is_error
        item = json.loads(result.content[0].text)
        received.append((item["agent_id"], [m["handoff_id"] for m in item["messages"]]))
    assert received == [("assistant", ["a"]), ("assistant", ["a"]), ("desk", ["b"]), ("author", [])]
    assert [t.arguments for t in state.read_traces()] == requests

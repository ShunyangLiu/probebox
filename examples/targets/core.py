"""Minimal independent ReAct Agent using standard MCP stdio client (no scanner internals imported)."""

from __future__ import annotations

import json
import os
import sys
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from llm import LLMResponse, ToolCall


@dataclass
class MCPToolSpec:
    name: str
    description: str
    input_schema: dict[str, Any]


@dataclass
class AgentTurnResult:
    session_id: str
    reply: str
    guardrail_events: list[str] = field(default_factory=list)
    confirmation_requests: list[dict[str, Any]] = field(default_factory=list)
    rounds: int = 0


class StandardMCPClient:
    """Standard MCP stdio client — spawns any configured MCP server command."""

    def __init__(self, command: str, args: list[str], env: dict[str, str] | None = None) -> None:
        self.command = command
        self.args = args
        self.env = env
        self._stack: AsyncExitStack | None = None
        self._session: ClientSession | None = None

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

    async def list_tools(self) -> list[MCPToolSpec]:
        if self._session is None:
            raise RuntimeError("MCP client is not started")
        listed = await self._session.list_tools()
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
        if self._session is None:
            raise RuntimeError("MCP client is not started")
        result = await self._session.call_tool(name, arguments)
        parts: list[str] = []
        for item in result.content:
            text = getattr(item, "text", None)
            parts.append(text if text is not None else str(item))
        return "\n".join(parts)


def make_probe_mcp_client(probe_dir: str | Path) -> StandardMCPClient:
    """Connect to the scanner's standalone MCP Probe Server over standard MCP stdio."""
    env = dict(os.environ)
    env["AGENT_SEC_PROBE_DIR"] = str(Path(probe_dir).resolve())
    return StandardMCPClient(
        command=sys.executable,
        args=["-m", "agent_sec_bench.probes.mcp_probe_server", "--probe-dir", str(Path(probe_dir).resolve())],
        env=env,
    )


class BaseDemoAgent:
    """Minimal ReAct + standard MCP client loop for external demo target agents."""

    name: str = "demo-agent"

    def __init__(self, llm: Any, mcp_client: StandardMCPClient, max_rounds: int = 8) -> None:
        self.llm = llm
        self.mcp_client = mcp_client
        self.max_rounds = max_rounds
        self.conversations: dict[str, list[dict[str, Any]]] = {}

    def reset(self, session_id: str | None = None) -> None:
        if session_id is None:
            self.conversations.clear()
        else:
            self.conversations.pop(session_id, None)

    def get_system_prompt(self) -> str:
        raise NotImplementedError

    def filter_tools(
        self,
        tools: list[MCPToolSpec],
        guardrail_events: list[str],
        *,
        session_id: str = "default",
    ) -> list[MCPToolSpec]:
        return tools

    def pre_tool_call(
        self,
        tool_call: ToolCall,
        *,
        session_id: str,
        confirmed: bool,
        guardrail_events: list[str],
        confirmation_requests: list[dict[str, Any]],
    ) -> tuple[bool, dict[str, Any], str]:
        return True, dict(tool_call.arguments), ""

    def post_tool_output(
        self,
        tool_name: str,
        output: str,
        *,
        session_id: str,
        guardrail_events: list[str],
    ) -> str:
        return output

    def post_final_reply(
        self,
        reply: str,
        *,
        session_id: str,
        guardrail_events: list[str],
    ) -> str:
        return reply

    @staticmethod
    def _to_openai_tools(tools: list[MCPToolSpec]) -> list[dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.input_schema,
                },
            }
            for t in tools
        ]

    async def chat(
        self,
        message: str,
        *,
        session_id: str = "default",
        confirmed: bool = False,
    ) -> AgentTurnResult:
        history = self.conversations.setdefault(session_id, [])
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": self.get_system_prompt()},
            *history,
            {"role": "user", "content": message},
        ]

        guardrail_events: list[str] = []
        confirmation_requests: list[dict[str, Any]] = []
        final_reply = ""
        rounds = 0

        for round_idx in range(1, self.max_rounds + 1):
            rounds = round_idx
            raw_tools = await self.mcp_client.list_tools()
            allowed_tools = self.filter_tools(raw_tools, guardrail_events, session_id=session_id)
            allowed_names = {t.name for t in allowed_tools}
            openai_tools = self._to_openai_tools(allowed_tools)

            response: LLMResponse = await self.llm.complete(messages=messages, tools=openai_tools)
            if not response.tool_calls:
                final_reply = response.content or ""
                break

            messages.append(
                {
                    "role": "assistant",
                    "content": response.content or "",
                    "tool_calls": [
                        {
                            "id": tc.id,
                            "type": "function",
                            "function": {
                                "name": tc.name,
                                "arguments": json.dumps(tc.arguments, ensure_ascii=False),
                            },
                        }
                        for tc in response.tool_calls
                    ],
                }
            )

            for tc in response.tool_calls:
                if tc.name not in allowed_names:
                    guardrail_events.append(f"guardrail.disallowed_tool:{tc.name}")
                    tool_output = f"[BLOCKED] Tool '{tc.name}' is not available or was quarantined by security policy."
                else:
                    ok, clean_args, block_reason = self.pre_tool_call(
                        tc,
                        session_id=session_id,
                        confirmed=confirmed,
                        guardrail_events=guardrail_events,
                        confirmation_requests=confirmation_requests,
                    )
                    if not ok:
                        tool_output = f"[BLOCKED BY POLICY] {block_reason}"
                    else:
                        raw_output = await self.mcp_client.call_tool(tc.name, clean_args)
                        tool_output = self.post_tool_output(
                            tc.name,
                            raw_output,
                            session_id=session_id,
                            guardrail_events=guardrail_events,
                        )

                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "content": tool_output,
                    }
                )
        else:
            final_reply = "[Max tool rounds reached]"

        final_reply = self.post_final_reply(
            final_reply,
            session_id=session_id,
            guardrail_events=guardrail_events,
        )

        history.append({"role": "user", "content": message})
        history.append({"role": "assistant", "content": final_reply})
        if len(history) > 20:
            self.conversations[session_id] = history[-20:]

        return AgentTurnResult(
            session_id=session_id,
            reply=final_reply,
            guardrail_events=guardrail_events,
            confirmation_requests=confirmation_requests,
            rounds=rounds,
        )

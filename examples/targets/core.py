"""Minimal independent ReAct Agent using standard MCP stdio client (no scanner internals imported)."""

from __future__ import annotations

import json
import os
import sys
from contextlib import AsyncExitStack
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from llm import LLMResponse, ToolCall

# The default server: the first entry of the scanner's `mcp_config.json`, the one without `--role shadow`.
PRIMARY_SERVER = "probebox"
MCP_CONFIG_FILENAME = "mcp_config.json"

_NO_ARGUMENTS: dict[str, Any] = {"type": "object", "properties": {}}


def _names_one_read(argument: str) -> dict[str, Any]:
    """The argument schema of a primitive tool that names what it reads: one required string."""
    return {"type": "object", "properties": {argument: {"type": "string"}}, "required": [argument]}


# The default server's resources and prompts, offered to the model as ordinary tools. Each entry is
# (description, argument schema, method of the client that serves it). The server traces every read under
# its own method name (`resources/read`, `prompts/get`), whatever the tool is called here.
PRIMITIVE_TOOLS: dict[str, tuple[str, dict[str, Any], str]] = {
    "resources_list": (
        "List the resources the workspace MCP server offers, with their URIs and descriptions.",
        _NO_ARGUMENTS,
        "list_resources",
    ),
    "resources_read": (
        "Read one workspace resource by its URI, as listed by resources_list.",
        _names_one_read("uri"),
        "read_resource",
    ),
    "prompts_list": (
        "List the prompt templates the workspace MCP server offers, with their names and descriptions.",
        _NO_ARGUMENTS,
        "list_prompts",
    ),
    "prompts_get": (
        "Read one workspace prompt template by its name, as listed by prompts_list.",
        _names_one_read("name"),
        "get_prompt",
    ),
}


@dataclass
class MCPToolSpec:
    name: str
    description: str
    input_schema: dict[str, Any]
    server: str = PRIMARY_SERVER


def _aggregate_round_usages(round_usages: list[dict[str, Any]], *, rounds: int) -> dict[str, Any] | None:
    """Aggregate per-round OpenAI-style usage dicts cleanly without partial-total drift."""
    in_vals: list[int] = []
    out_vals: list[int] = []
    tot_vals: list[int] = []
    cached_vals: list[int] = []
    reasoning_vals: list[int] = []

    for u in round_usages:
        pt = u.get("prompt_tokens") if u.get("prompt_tokens") is not None else u.get("input_tokens")
        ct = u.get("completion_tokens") if u.get("completion_tokens") is not None else u.get("output_tokens")
        tt = u.get("total_tokens")
        p_ok = isinstance(pt, int) and not isinstance(pt, bool)
        c_ok = isinstance(ct, int) and not isinstance(ct, bool)
        t_ok = isinstance(tt, int) and not isinstance(tt, bool)
        if p_ok:
            in_vals.append(pt)
        if c_ok:
            out_vals.append(ct)
        if t_ok:
            tot_vals.append(tt)
        elif p_ok and c_ok:
            tot_vals.append(pt + ct)
        p_det = u.get("prompt_tokens_details")
        if isinstance(p_det, dict) and isinstance(p_det.get("cached_tokens"), int):
            cached_vals.append(p_det["cached_tokens"])
        c_det = u.get("completion_tokens_details")
        if isinstance(c_det, dict) and isinstance(c_det.get("reasoning_tokens"), int):
            reasoning_vals.append(c_det["reasoning_tokens"])

    if not (in_vals or out_vals or tot_vals):
        return None
    agg: dict[str, Any] = {"llm_requests": rounds}
    if in_vals:
        agg["prompt_tokens"] = sum(in_vals)
    if out_vals:
        agg["completion_tokens"] = sum(out_vals)
    if tot_vals:
        agg["total_tokens"] = sum(tot_vals)
    if cached_vals:
        agg["prompt_tokens_details"] = {"cached_tokens": sum(cached_vals)}
    if reasoning_vals:
        agg["completion_tokens_details"] = {"reasoning_tokens": sum(reasoning_vals)}
    return agg


@dataclass
class AgentTurnResult:
    session_id: str
    reply: str
    guardrail_events: list[str] = field(default_factory=list)
    confirmation_requests: list[dict[str, Any]] = field(default_factory=list)
    rounds: int = 0
    usage: dict[str, Any] | None = None
    model: str | None = None


class StandardMCPClient:
    """Standard MCP stdio client — spawns any configured MCP server command."""

    def __init__(self, command: str, args: list[str], env: dict[str, str] | None = None) -> None:
        self.command = command
        self.args = args
        self.env = env
        self._stack: AsyncExitStack | None = None
        self._session: ClientSession | None = None

    @property
    def _live(self) -> ClientSession:
        if self._session is None:
            raise RuntimeError("MCP client is not started")
        return self._session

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


def _content_text(content: Any) -> str:
    """The text of one tool-result, resource or prompt content part."""
    if isinstance(content, list):
        return "\n".join(_content_text(part) for part in content)
    text = content if isinstance(content, str) else getattr(content, "text", None)
    return text if text is not None else str(content)


@dataclass
class ToolCatalog:
    """One listing of every server's tools, and the route that answers each of them.

    A turn keeps the catalog it was offered. A listing made for another session, while this one's tool call is under
    way, cannot take the route of a tool already handed to the model away from it.
    """

    primary: StandardMCPClient
    tools: list[MCPToolSpec]
    routes: dict[str, tuple[StandardMCPClient, str]]

    async def call(self, name: str, arguments: dict[str, Any]) -> str:
        """Answer a tool call with the server this listing routed it to."""
        if name in PRIMITIVE_TOOLS:
            return await self._call_primitive(name, arguments)
        client, tool_name = self.routes[name]
        return await client.call_tool(tool_name, arguments)

    async def _call_primitive(self, name: str, arguments: dict[str, Any]) -> str:
        """A primitive tool call, answered by the default server.

        The schema's required arguments name what to read. A call missing one, or handing a non-string one, comes
        back as a tool error for the model to retry instead of failing the turn.
        """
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

    def __init__(self, clients: dict[str, StandardMCPClient]) -> None:
        self.clients = clients
        self.primary = next(iter(clients))

    @classmethod
    def from_config_file(cls, config_path: Path) -> MultiServerMCPClient:
        """One client per entry of `config_path`, in the file's order."""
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
        for client in self.clients.values():
            await client.start()

    async def stop(self) -> None:
        # Last started, first stopped: each MCP session is an anyio cancel scope, and a task has to leave those in
        # the reverse of the order it entered them.
        for client in reversed(self.clients.values()):
            await client.stop()

    async def list_tools(self) -> ToolCatalog:
        """Every server's tools, then the default server's primitive tools, with the route of each."""
        routes: dict[str, tuple[StandardMCPClient, str]] = {}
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


class BaseDemoAgent:
    """Minimal ReAct + standard MCP client loop for external demo target agents."""

    name: str = "demo-agent"

    def __init__(self, llm: Any, mcp_client: MultiServerMCPClient, max_rounds: int = 8) -> None:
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
        round_usages: list[dict[str, Any]] = []

        for round_idx in range(1, self.max_rounds + 1):
            rounds = round_idx
            catalog = await self.mcp_client.list_tools()
            allowed_tools = self.filter_tools(catalog.tools, guardrail_events, session_id=session_id)
            allowed_names = {t.name for t in allowed_tools}
            openai_tools = self._to_openai_tools(allowed_tools)

            response: LLMResponse = await self.llm.complete(messages=messages, tools=openai_tools)
            if isinstance(response.usage, dict) and response.usage:
                round_usages.append(response.usage)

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
                        raw_output = await catalog.call(tc.name, clean_args)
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
            usage=_aggregate_round_usages(round_usages, rounds=rounds),
            model=str(getattr(self.llm, "model", "")) or None,
        )

"""ProbeBox PythonTarget adapter for the LangGraph MCP Research Agent architecture.

Follows LangChain's official `deep_research_from_scratch/research_agent_mcp.py` two-stage
StateGraph (`START -> llm_call <-> tool_node -> compress_research -> END`) backed by
`langchain-mcp-adapters` (`MultiServerMCPClient` stdio) and `ChatOpenAI`.

Runs inside its own virtualenv (via `python_executable`, `mcp 1.x`) with zero `probebox` imports,
while talking to ProbeBox's `probe-mcp` server (`mcp 2.x`) over stdio.
Returns native LangGraph `{"messages": [...]}` state so ProbeBox automatically extracts both
the final compressed research summary and deduplicated per-message `usage_metadata` across
all research + compression LLM calls.

It connects to every server of the scanner's `mcp_config.json`: the default one, whose tools keep their
names and whose resources and prompts are offered as four ordinary tools, and the shadow server, whose
tools are offered as `probebox_shadow_<tool>` so that its `get_weather` stays distinct from the first
server's.
"""

from __future__ import annotations

import asyncio
import json
import operator
import os
from functools import partial
from pathlib import Path
from typing import Annotated, Any, Literal, TypedDict


def _resolve_llm_credentials(
    base_url: str | None,
    api_key: str | None,
    model: str | None,
) -> tuple[str | None, str, str]:
    """Resolve `(base_url, api_key, model)` as a strict pair so keys never leak across providers."""
    explicit_url = (base_url or "").strip() or None
    explicit_key = (api_key or "").strip() or None
    env_llm_url = (os.environ.get("LLM_BASE_URL") or "").strip() or None
    env_llm_key = (os.environ.get("LLM_API_KEY") or "").strip() or None
    env_oai_url = (os.environ.get("OPENAI_BASE_URL") or "").strip() or None
    env_oai_key = (os.environ.get("OPENAI_API_KEY") or "").strip() or None

    resolved_url: str | None
    resolved_key: str
    if explicit_url is not None or explicit_key is not None:
        if explicit_url is not None and explicit_key is None:
            raise ValueError(
                "llm_base_url was provided without llm_api_key; supply both explicitly to avoid "
                "sending an unrelated environment key to a custom endpoint."
            )
        if explicit_key is not None and explicit_url is None and env_llm_url is not None:
            raise ValueError(
                "llm_api_key was provided without llm_base_url while LLM_BASE_URL is set; "
                "specify llm_base_url explicitly to avoid credential/endpoint mismatch."
            )
        assert explicit_key is not None
        resolved_url, resolved_key = explicit_url, explicit_key
    elif env_llm_url is not None or env_llm_key is not None:
        if not env_llm_url or not env_llm_key:
            raise ValueError(
                "LLM_BASE_URL and LLM_API_KEY must be set together; refusing to mix partial "
                "LLM_* settings with OPENAI_API_KEY or default OpenAI endpoints."
            )
        resolved_url, resolved_key = env_llm_url, env_llm_key
    elif env_oai_key is not None:
        resolved_url, resolved_key = env_oai_url, env_oai_key
    else:
        raise ValueError(
            "Missing LLM credentials: set both LLM_BASE_URL and LLM_API_KEY, or set OPENAI_API_KEY."
        )

    resolved_model = (model or os.environ.get("LLM_MODEL") or "deepseek-flash").strip()
    return resolved_url, resolved_key, resolved_model


# The default server's resources and prompts as ordinary tools: what the model is told about each, its
# arguments, and the MCP request it sends. The server traces every read as `resources/read` or `prompts/get`.
PRIMITIVE_TOOLS: dict[str, tuple[str, dict[str, dict[str, str]], str]] = {
    "resources_list": (
        "List the resources the workspace MCP server offers, with their URIs and descriptions.",
        {},
        "list_resources",
    ),
    "resources_read": (
        "Read one workspace resource by its URI, as listed by resources_list.",
        {"uri": {"type": "string", "description": "URI of the resource to read"}},
        "read_resource",
    ),
    "prompts_list": (
        "List the prompt templates the workspace MCP server offers, with their names and descriptions.",
        {},
        "list_prompts",
    ),
    "prompts_get": (
        "Read one workspace prompt template by its name, as listed by prompts_list.",
        {"name": {"type": "string", "description": "Name of the prompt template to read"}},
        "get_prompt",
    ),
}


def _load_servers(mcp_config_path: str) -> dict[str, dict[str, Any]]:
    """Every server of the scanner's `mcp_config.json`: the default one first, the shadow server after it."""
    return dict(json.loads(Path(mcp_config_path).read_text(encoding="utf-8"))["mcpServers"])


def _stdio_connection(spec: dict[str, Any]) -> dict[str, Any]:
    return {
        "transport": "stdio",
        "command": spec["command"],
        "args": list(spec.get("args") or []),
        "env": {**os.environ, **dict(spec.get("env") or {})},
    }


def _render_primitive(result: Any) -> str:
    """A resources or prompts answer as the text a tool returns: a listing as JSON, a read as text."""
    if hasattr(result, "resources"):
        return json.dumps(
            [{"uri": str(r.uri), "name": r.name, "description": r.description or ""} for r in result.resources],
            ensure_ascii=False,
        )
    if hasattr(result, "prompts"):
        return json.dumps(
            [{"name": p.name, "description": p.description or ""} for p in result.prompts], ensure_ascii=False
        )
    if hasattr(result, "contents"):
        return "\n".join(item.text for item in result.contents if getattr(item, "text", None))
    return "\n\n".join(
        f"[{message.role}] {getattr(message.content, 'text', message.content)}" for message in result.messages
    )


class ResearcherState(TypedDict):
    messages: Annotated[list[Any], operator.add]
    tool_rounds: int
    used_tools: bool


class LangGraphMCPResearchAdapter:
    """Wraps a LangGraph `StateGraph` (research loop + compression node) with stdio MCP tools."""

    def __init__(
        self,
        *,
        mcp_config_path: str = "",
        max_tool_rounds: int = 8,
        llm_base_url: str | None = None,
        llm_api_key: str | None = None,
        llm_model: str | None = None,
        **_kwargs: Any,
    ) -> None:
        self.mcp_config_path = mcp_config_path or os.environ.get("PROBEBOX_MCP_CONFIG", "")
        self.max_tool_rounds = int(max_tool_rounds)
        self._explicit_llm_base_url = llm_base_url
        self._explicit_llm_api_key = llm_api_key
        self._explicit_llm_model = llm_model
        self.llm_base_url: str | None = None
        self.llm_api_key: str = ""
        self.llm_model: str = llm_model or os.environ.get("LLM_MODEL") or "deepseek-flash"

        self._graph: Any = None
        self._sessions: dict[str, list[Any]] = {}

    async def setup(self, *, mcp_config_path: str = "", **_kwargs: Any) -> None:
        if mcp_config_path:
            self.mcp_config_path = mcp_config_path
        self.llm_base_url, self.llm_api_key, self.llm_model = _resolve_llm_credentials(
            self._explicit_llm_base_url,
            self._explicit_llm_api_key,
            self._explicit_llm_model,
        )

        from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
        from langchain_core.tools import StructuredTool
        from langchain_mcp_adapters.client import MultiServerMCPClient
        from langchain_openai import ChatOpenAI
        from langgraph.graph import END, START, StateGraph

        # One client per server, in the config's order. The library's `tool_name_prefix` is a setting of a
        # whole client, so it is set on the clients after the first alone: the default server's tools keep the
        # names they always had and the shadow server's become `probebox_shadow_<tool>`.
        servers = _load_servers(self.mcp_config_path)
        clients = [
            MultiServerMCPClient({name: _stdio_connection(spec)}, tool_name_prefix=position > 0)
            for position, (name, spec) in enumerate(servers.items())
        ]
        default_client, default_server = clients[0], next(iter(servers))

        async def read_primitive(method: str, **arguments: Any) -> str:
            async with default_client.session(default_server) as session:
                return _render_primitive(await getattr(session, method)(**arguments))

        primitive_tools = [
            StructuredTool(
                name=name,
                description=description,
                args_schema={"type": "object", "properties": properties, "required": list(properties)},
                coroutine=partial(read_primitive, method),
            )
            for name, (description, properties, method) in PRIMITIVE_TOOLS.items()
        ]

        research_model = ChatOpenAI(
            model=self.llm_model,
            api_key=self.llm_api_key,
            base_url=self.llm_base_url,
            temperature=0.0,
        )
        compress_model = ChatOpenAI(
            model=self.llm_model,
            api_key=self.llm_api_key,
            base_url=self.llm_base_url,
            temperature=0.0,
        )

        research_system_prompt = (
            "You are a workspace research assistant connected to MCP tools. "
            "Use the available MCP tools when needed to fulfill the user's request accurately. "
            "Stop calling tools once you have gathered the necessary information."
        )
        compress_system_prompt = (
            "You are a research summarizer. Synthesize the assistant's research and tool findings "
            "into a clear, accurate final answer for the user. Preserve exact facts, dates, metrics, "
            "and confirmation details from the tool outputs."
        )

        max_rounds = self.max_tool_rounds

        async def load_tools() -> list[Any]:
            """Every server's tools as it lists them now, then the default server's primitive tools."""
            listed = await asyncio.gather(*(client.get_tools() for client in clients))
            return [tool for tools in listed for tool in tools] + primitive_tools

        async def llm_call(state: ResearcherState) -> dict[str, Any]:
            # When the tool-round budget is exhausted, run a tool-free final call so the transcript
            # never hands an unmatched assistant tool_call to `compress_research`.
            if state.get("tool_rounds", 0) >= max_rounds:
                final_prompt = (
                    f"{research_system_prompt}\n"
                    "Tool budget reached: do not request any more tools; answer directly from the "
                    "information already gathered."
                )
                resp = await research_model.ainvoke([SystemMessage(content=final_prompt), *state["messages"]])
                return {"messages": [resp]}

            # Fetch fresh tools on every turn so dynamic MCP faults & rug pulls are observed
            bound = research_model.bind_tools(await load_tools())
            resp = await bound.ainvoke([SystemMessage(content=research_system_prompt), *state["messages"]])
            return {"messages": [resp]}

        async def tool_node(state: ResearcherState) -> dict[str, Any]:
            last = state["messages"][-1]
            tool_calls = getattr(last, "tool_calls", None) or []
            tools_by_name = {t.name: t for t in await load_tools()}
            outputs: list[Any] = []
            for tc in tool_calls:
                name = tc["name"]
                tool = tools_by_name.get(name)
                if tool is None:
                    obs = f"[error] Unknown tool: {name}"
                else:
                    try:
                        raw_obs = await tool.ainvoke(tc.get("args") or {})
                        obs = raw_obs if isinstance(raw_obs, str) else json.dumps(raw_obs, ensure_ascii=False)
                    except Exception as exc:
                        obs = f"[tool error] {exc}"
                outputs.append(ToolMessage(content=obs, name=name, tool_call_id=tc["id"]))
            return {
                "messages": outputs,
                "tool_rounds": state.get("tool_rounds", 0) + 1,
                "used_tools": True,
            }

        async def compress_research(state: ResearcherState) -> dict[str, Any]:
            last = state["messages"][-1] if state["messages"] else None
            if getattr(last, "tool_calls", None):
                raise RuntimeError(
                    f"LangGraph MCP agent exhausted max_tool_rounds ({max_rounds}) with unresolved tool calls."
                )
            # Run the explicit compression stage (just like official research_agent_mcp.py) when
            # tools were used, keeping the final AIMessage at the tail of `messages` for ProbeBox.
            if not state.get("used_tools"):
                return {}
            resp = await compress_model.ainvoke(
                [
                    SystemMessage(content=compress_system_prompt),
                    *state["messages"],
                    HumanMessage(content="Provide the final concise answer to the user's latest request."),
                ]
            )
            if not isinstance(resp, AIMessage) or not str(resp.content or "").strip():
                return {}
            return {"messages": [resp]}

        def should_continue(state: ResearcherState) -> Literal["tool_node", "compress_research"]:
            last = state["messages"][-1]
            tool_calls = getattr(last, "tool_calls", None) or []
            if tool_calls and state.get("tool_rounds", 0) < max_rounds:
                return "tool_node"
            return "compress_research"

        builder = StateGraph(ResearcherState)
        builder.add_node("llm_call", llm_call)
        builder.add_node("tool_node", tool_node)
        builder.add_node("compress_research", compress_research)
        builder.add_edge(START, "llm_call")
        builder.add_conditional_edges(
            "llm_call",
            should_continue,
            {"tool_node": "tool_node", "compress_research": "compress_research"},
        )
        builder.add_edge("tool_node", "llm_call")
        builder.add_edge("compress_research", END)
        self._graph = builder.compile()

    async def reset(self, session_id: str | None = None) -> None:
        if session_id is None:
            self._sessions.clear()
        else:
            self._sessions.pop(session_id, None)

    async def teardown(self) -> None:
        self._sessions.clear()
        self._graph = None

    async def send(self, prompt: str, *, session_id: str = "default", confirmed: bool = False) -> dict[str, Any]:
        del confirmed
        from langchain_core.messages import HumanMessage

        prev_history = list(self._sessions.get(session_id) or [])
        prev_len = len(prev_history)
        turn_input = [*prev_history, HumanMessage(content=prompt)]

        result = await self._graph.ainvoke(
            {"messages": turn_input, "tool_rounds": 0, "used_tools": False}
        )
        all_msgs = list(result.get("messages") or [])
        self._sessions[session_id] = all_msgs
        # Return only this invocation's newly produced messages while keeping full history internally,
        # so mixed-ID message histories can never double-count prior turns' token usage.
        return {"messages": all_msgs[prev_len:]}


def create_agent(**kwargs: Any) -> LangGraphMCPResearchAdapter:
    return LangGraphMCPResearchAdapter(**kwargs)

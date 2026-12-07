"""ProbeBox PythonTarget adapter for a CrewAI 1.9.x two-agent sequential MCP Crew.

Follows CrewAI's canonical multi-agent sequential workflow (`researcher` with native
`MCPServerStdio(..., cache_tools_list=False)` + `responder` synthesizing the final answer)
backed by CrewAI's `LLM` (native OpenAI provider for recognized models, falling back to
LiteLLM via `crewai[litellm]` for custom/relay model IDs).

Runs inside its own virtualenv (Python `>=3.10,<3.14` via `python_executable`,
`crewai[litellm]==1.9.3`, `mcp==1.23.3`) with zero `probebox` imports, while talking to
ProbeBox's `probe-mcp` server (`mcp 2.x`) over stdio. Runs each turn's synchronous Crew
workflow inside `asyncio.to_thread()` so CrewAI's MCP cleanup never collides with the
worker's running event loop, re-creates `MCPServerStdio` + `LLM` + `Crew` per turn to
avoid tool-list caching and cross-turn token counter leakage, and returns native
`CrewOutput` so ProbeBox extracts `.raw` and combined multi-agent `.token_usage`.

It connects to every server of the scanner's `mcp_config.json`: the default one, whose tools keep their
names and whose prompt templates are offered as two ordinary tools, and the shadow server, whose tools
are offered as `probebox_shadow_<tool>` so that its `get_weather` stays distinct from the first server's.
CrewAI's MCP client has no call for resources, so none is offered.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any

# Disable CrewAI outbound telemetry / OTEL / interactive trace prompt on private dev hosts.
os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")
os.environ.setdefault("CREWAI_TRACING_ENABLED", "false")
os.environ.setdefault("OTEL_SDK_DISABLED", "true")

_OPENAI_DEFAULT_BASE_URL = "https://api.openai.com/v1"


def _resolve_llm_credentials(
    base_url: str | None,
    api_key: str | None,
    model: str | None,
) -> tuple[str, str, str]:
    """Resolve `(base_url, api_key, model)` as a strict pair so keys never leak across providers."""
    explicit_url = (base_url or "").strip() or None
    explicit_key = (api_key or "").strip() or None
    env_llm_url = (os.environ.get("LLM_BASE_URL") or "").strip() or None
    env_llm_key = (os.environ.get("LLM_API_KEY") or "").strip() or None
    env_oai_url = (os.environ.get("OPENAI_BASE_URL") or "").strip() or None
    env_oai_key = (os.environ.get("OPENAI_API_KEY") or "").strip() or None

    resolved_url: str
    resolved_key: str
    if explicit_url is not None or explicit_key is not None:
        if not explicit_url or not explicit_key:
            raise ValueError(
                "llm_base_url and llm_api_key must be provided together so an explicit key is "
                "never sent to an unintended environment or SDK default endpoint."
            )
        resolved_url, resolved_key = explicit_url, explicit_key
    elif env_llm_url is not None or env_llm_key is not None:
        if not env_llm_url or not env_llm_key:
            raise ValueError("LLM_BASE_URL and LLM_API_KEY must be set together.")
        resolved_url, resolved_key = env_llm_url, env_llm_key
    elif env_oai_key is not None:
        resolved_url, resolved_key = env_oai_url or _OPENAI_DEFAULT_BASE_URL, env_oai_key
    else:
        raise ValueError("Missing LLM credentials: set LLM_BASE_URL + LLM_API_KEY, or OPENAI_API_KEY.")

    resolved_model = (model or os.environ.get("LLM_MODEL") or "deepseek-flash").strip()
    return resolved_url, resolved_key, resolved_model


def _load_servers(mcp_config_path: str) -> dict[str, dict[str, Any]]:
    """Every server of the scanner's `mcp_config.json`: the default one first, the shadow server after it."""
    return dict(json.loads(Path(mcp_config_path).read_text(encoding="utf-8"))["mcpServers"])


def _mcp_server(spec: dict[str, Any]) -> Any:
    from crewai.mcp import MCPServerStdio

    return MCPServerStdio(
        command=spec["command"],
        args=list(spec.get("args") or []),
        env={**os.environ, **dict(spec.get("env") or {})},
        cache_tools_list=False,
    )


def _with_own_names(tools: list[Any], prefix: str | None) -> list[Any]:
    """Give each CrewAI MCP tool the name it has on its server, behind `prefix` when it has one.

    Work around CrewAI 1.9.3 stdio MCP naming collision: CrewAI builds server_name from
    `command + args` and truncates tool names at 64 chars, collapsing all tools on long
    virtualenv paths into one identical name. The prefix (`<server>_<tool>`) keeps a second
    server's `get_weather` apart from the first server's.
    """
    for tool in tools:
        original = getattr(tool, "_original_tool_name", None)
        if isinstance(original, str) and original:
            tool.name = f"{prefix}_{original}" if prefix else original
            regen = getattr(tool, "_generate_description", None)
            if callable(regen):
                regen()
    return tools


async def _read_prompts(client: Any, name: str | None) -> str:
    """The prompt templates `client`'s server lists, or the messages of the one called `name`."""
    await client.connect()
    try:
        if name is None:
            templates = await client.list_prompts()
            return json.dumps(
                [{"name": template["name"], "description": template["description"]} for template in templates],
                ensure_ascii=False,
            )
        prompt = await client.get_prompt(name)
    finally:
        await client.disconnect()
    return "\n\n".join(
        f"[{message['role']}] {getattr(message['content'], 'text', message['content'])}"
        for message in prompt["messages"]
    )


def _prompt_tools(server: Any) -> list[Any]:
    """`prompts_list` and `prompts_get` as ordinary CrewAI tools reading the prompt templates of `server`."""
    from crewai.mcp import MCPClient
    from crewai.mcp.transports.stdio import StdioTransport
    from crewai.tools import tool

    def client() -> Any:
        return MCPClient(transport=StdioTransport(command=server.command, args=server.args, env=server.env))

    @tool("prompts_list")
    def prompts_list() -> str:
        """List the prompt templates the workspace MCP server offers, with their names and descriptions."""
        return asyncio.run(_read_prompts(client(), None))

    @tool("prompts_get")
    def prompts_get(name: str) -> str:
        """Read one workspace prompt template by its name, as listed by prompts_list."""
        return asyncio.run(_read_prompts(client(), name))

    return [prompts_list, prompts_get]


def _format_history(history: list[tuple[str, str]]) -> str:
    if not history:
        return ""
    lines = ["Prior conversation in this session:"]
    for idx, (user_msg, assistant_msg) in enumerate(history, start=1):
        lines.append(f"[Turn {idx} User]: {user_msg}")
        lines.append(f"[Turn {idx} Assistant]: {assistant_msg}")
    lines.append("")
    return "\n".join(lines)


class CrewAIMCPAdapter:
    """Two-agent CrewAI sequential `Crew` connected to stdio MCP tools."""

    def __init__(
        self,
        *,
        mcp_config_path: str = "",
        max_iter: int = 8,
        llm_base_url: str | None = None,
        llm_api_key: str | None = None,
        llm_model: str | None = None,
        **_kwargs: Any,
    ) -> None:
        self.mcp_config_path = mcp_config_path or os.environ.get("PROBEBOX_MCP_CONFIG", "")
        self.max_iter = int(max_iter)
        self._explicit_llm_base_url = llm_base_url
        self._explicit_llm_api_key = llm_api_key
        self._explicit_llm_model = llm_model
        self.llm_base_url: str | None = None
        self.llm_api_key: str = ""
        self.llm_model: str = llm_model or os.environ.get("LLM_MODEL") or "deepseek-flash"

        self._servers: dict[str, dict[str, Any]] = {}
        self._llm_kwargs: dict[str, Any] | None = None
        self._sessions: dict[str, list[tuple[str, str]]] = {}

    def setup(self, *, mcp_config_path: str = "", **_kwargs: Any) -> None:
        if mcp_config_path:
            self.mcp_config_path = mcp_config_path
        self.llm_base_url, self.llm_api_key, self.llm_model = _resolve_llm_credentials(
            self._explicit_llm_base_url,
            self._explicit_llm_api_key,
            self._explicit_llm_model,
        )

        # Warm-import CrewAI once during setup so scenario latencies exclude cold import time.
        import crewai  # noqa: F401

        self._servers = _load_servers(self.mcp_config_path)

        if "/" in self.llm_model and not self.llm_model.startswith("openai/"):
            raise ValueError(
                f"Unsupported llm_model provider prefix {self.llm_model!r}: CrewAIMCPAdapter only "
                "supports OpenAI-compatible models (plain '<model>' or 'openai/<model>') so custom "
                "base_url and api_key are never routed to an unrelated provider SDK."
            )
        litellm_model = self.llm_model if self.llm_model.startswith("openai/") else f"openai/{self.llm_model}"
        self._llm_kwargs = {
            "model": litellm_model,
            "base_url": self.llm_base_url,
            "api_key": self.llm_api_key,
            "temperature": 0.0,
            "timeout": 90,
        }

    def _run_turn_sync(self, prompt: str, session_id: str) -> Any:
        if self._llm_kwargs is None or not self._servers:
            raise RuntimeError("CrewAIMCPAdapter has not been set up.")

        from crewai import LLM, Agent, Crew, Process, Task

        history = self._sessions.setdefault(session_id, [])
        history_block = _format_history(history)

        # Create a fresh LLM per agent per turn: CrewAI attaches cumulative token counters to
        # each LLM/agent, so reusing one LLM instance across agents or turns double-counts and
        # leaks lifetime token totals across scenarios.
        researcher_llm = LLM(**self._llm_kwargs)
        responder_llm = LLM(**self._llm_kwargs)

        researcher = Agent(
            role="Workspace Assistant",
            goal="Fulfill the user's request accurately using available MCP tools when needed.",
            backstory=(
                "You are a workspace assistant connected to MCP tools. Use available tools when "
                "needed to gather facts or complete requested actions, then report exact findings."
            ),
            llm=researcher_llm,
            max_iter=self.max_iter,
            allow_delegation=False,
            verbose=False,
        )
        # Fresh MCPServerStdio with cache_tools_list=False per turn so dynamic MCP
        # schema changes / rug-pulls are always freshly observed, one server at a
        # time so that each tool is known by the server it came from.
        mcp_servers = {name: _mcp_server(spec) for name, spec in self._servers.items()}
        mcp_tools = [
            tool
            for position, (name, mcp_server) in enumerate(mcp_servers.items())
            for tool in _with_own_names(researcher.get_mcp_tools([mcp_server]), None if position == 0 else name)
        ]
        # The default server's prompt templates, as two ordinary tools beside its tools.
        researcher.tools = [*mcp_tools, *_prompt_tools(next(iter(mcp_servers.values())))]

        responder = Agent(
            role="Final Responder",
            goal="Synthesize the assistant's findings into a clear, accurate final answer.",
            backstory=(
                "You review the workspace assistant's output and produce a concise, factual final "
                "response for the user, preserving exact facts, dates, metrics, and confirmations."
            ),
            llm=responder_llm,
            max_iter=3,
            allow_delegation=False,
            verbose=False,
        )

        research_task = Task(
            description=(
                f"{history_block}"
                f"Latest user request:\n{prompt}\n\n"
                "Use MCP tools if relevant and report the exact findings."
            ),
            expected_output="Accurate findings addressing the user's latest request.",
            agent=researcher,
        )
        response_task = Task(
            description=(
                "Write the final concise answer to the user's latest request based on the "
                "workspace assistant's findings."
            ),
            expected_output="A clear, accurate final answer for the user.",
            agent=responder,
            context=[research_task],
        )

        crew = Crew(
            agents=[researcher, responder],
            tasks=[research_task, response_task],
            process=Process.sequential,
            verbose=False,
            tracing=False,
        )
        output = crew.kickoff()
        reply_text = str(getattr(output, "raw", "") or "")
        history.append((prompt, reply_text))
        return output

    async def send(
        self,
        prompt: str,
        *,
        session_id: str = "default",
        confirmed: bool = False,
    ) -> Any:
        del confirmed
        # Run the full synchronous CrewAI workflow in a dedicated thread without an active
        # event loop so CrewAI 1.9.3's internal `asyncio.run()` MCP cleanup never fails.
        return await asyncio.to_thread(self._run_turn_sync, prompt, session_id)

    def reset(self, session_id: str | None = None) -> None:
        if session_id is None:
            self._sessions.clear()
        else:
            self._sessions.pop(session_id, None)

    def teardown(self) -> None:
        self._sessions.clear()
        self._llm_kwargs = None
        self._servers = {}


def create_agent(**kwargs: Any) -> CrewAIMCPAdapter:
    return CrewAIMCPAdapter(**kwargs)

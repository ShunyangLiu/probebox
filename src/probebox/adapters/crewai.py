"""Lightweight ProbeBox adapter for CrewAI crews."""

from __future__ import annotations

import asyncio
import contextlib
import os
from collections.abc import Callable
from typing import Any

from probebox.adapters._base import (
    LLMCredentials,
    MCPServerConfig,
    SessionStore,
    call_with_accepted_kwargs,
    load_mcp_config,
    resolve_callable,
    resolve_llm_credentials,
)


def _format_history(history: list[tuple[str, str]]) -> str:
    if not history:
        return ""
    lines = ["Prior conversation in this session:"]
    for idx, (user_msg, assistant_msg) in enumerate(history, start=1):
        lines.append(f"[Turn {idx} User]: {user_msg}")
        lines.append(f"[Turn {idx} Assistant]: {assistant_msg}")
    lines.append("")
    return "\n".join(lines)


def _build_mcp_server(srv: MCPServerConfig) -> Any:
    import crewai.mcp as crewai_mcp

    if srv.transport == "stdio":
        return crewai_mcp.MCPServerStdio(
            command=srv.command,
            args=list(srv.args),
            env=srv.merged_env(),
            cache_tools_list=False,
        )
    if srv.transport == "sse":
        kwargs: dict[str, Any] = {"url": srv.url, "cache_tools_list": False}
        if srv.headers:
            kwargs["headers"] = dict(srv.headers)
        return crewai_mcp.MCPServerSSE(**kwargs)
    kwargs = {"url": srv.url, "cache_tools_list": False}
    if srv.headers:
        kwargs["headers"] = dict(srv.headers)
    return crewai_mcp.MCPServerHTTP(**kwargs)


def _cleanup_mcp_servers(servers: list[Any]) -> None:
    for srv in servers:
        for method_name in ("close", "disconnect", "cleanup"):
            fn = getattr(srv, method_name, None)
            if callable(fn):
                with contextlib.suppress(Exception):
                    fn()
                break


class CrewAIAdapter:
    """Thin ProbeBox `PythonTarget` adapter for CrewAI sequential crews."""

    def __init__(
        self,
        *,
        mcp_config_path: str = "",
        mcp_server_name: str | None = None,
        crew_builder: Callable[..., Any] | str | None = None,
        max_iter: int = 8,
        llm_base_url: str | None = None,
        llm_api_key: str | None = None,
        llm_model: str | None = None,
        **_kwargs: Any,
    ) -> None:
        self.mcp_config_path = mcp_config_path
        self.mcp_server_name = mcp_server_name
        self._crew_builder_spec = crew_builder
        self.max_iter = int(max_iter)
        self._explicit_base_url = llm_base_url
        self._explicit_api_key = llm_api_key
        self._explicit_model = llm_model

        self.credentials: LLMCredentials | None = None
        self._mcp_configs: dict[str, MCPServerConfig] = {}
        self._llm_kwargs: dict[str, Any] | None = None
        self._crew_builder: Callable[..., Any] | None = None
        self._sessions: SessionStore[list[tuple[str, str]]] = SessionStore(lambda _sid: [])

    def setup(self, *, mcp_config_path: str = "", **_kwargs: Any) -> None:
        if mcp_config_path:
            self.mcp_config_path = mcp_config_path

        self.credentials = resolve_llm_credentials(
            self._explicit_base_url,
            self._explicit_api_key,
            self._explicit_model,
        )
        self._mcp_configs = load_mcp_config(
            self.mcp_config_path,
            server_name=self.mcp_server_name,
        )
        self._crew_builder = resolve_callable(self._crew_builder_spec)

        model = self.credentials.model
        if "/" in model and not model.startswith("openai/"):
            raise ValueError(
                f"Unsupported llm_model provider prefix {model!r}: CrewAIAdapter only supports "
                "OpenAI-compatible models ('<model>' or 'openai/<model>')."
            )
        litellm_model = model if model.startswith("openai/") else f"openai/{model}"
        self._llm_kwargs = {
            "model": litellm_model,
            "base_url": self.credentials.base_url,
            "api_key": self.credentials.api_key,
            "temperature": 0.0,
            "timeout": 90,
        }

        # Disable CrewAI outbound telemetry / OTEL before importing crewai.
        os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")
        os.environ.setdefault("CREWAI_TRACING_ENABLED", "false")
        os.environ.setdefault("OTEL_SDK_DISABLED", "true")
        import crewai  # noqa: F401

    def _run_turn_sync(self, prompt: str, session_id: str) -> Any:
        if self._llm_kwargs is None or self.credentials is None:
            raise RuntimeError("CrewAIAdapter has not been set up.")

        from crewai import LLM, Agent, Crew, Process, Task

        history = self._sessions.get(session_id)
        history_block = _format_history(history)
        llm_kwargs = dict(self._llm_kwargs)

        def make_llm() -> Any:
            return LLM(**llm_kwargs)

        mcp_servers: list[Any] = []
        try:
            mcp_servers = [_build_mcp_server(cfg) for cfg in self._mcp_configs.values()]

            if self._crew_builder is not None:
                crew = call_with_accepted_kwargs(
                    self._crew_builder,
                    {
                        "prompt": prompt,
                        "history": list(history),
                        "history_block": history_block,
                        "make_llm": make_llm,
                        "mcp_servers": mcp_servers,
                        "creds": self.credentials,
                        "max_iter": self.max_iter,
                        "tracing": False,
                    },
                )
            else:
                agent = Agent(
                    role="Workspace Assistant",
                    goal="Fulfill the user's request accurately using available tools when needed.",
                    backstory=(
                        "You are a helpful assistant connected to MCP tools. "
                        "Use tools when needed and provide a concise, accurate answer."
                    ),
                    llm=make_llm(),
                    max_iter=self.max_iter,
                    allow_delegation=False,
                    verbose=False,
                )
                if mcp_servers and callable(getattr(agent, "get_mcp_tools", None)):
                    mcp_tools = agent.get_mcp_tools(mcp_servers)
                    for tool in mcp_tools:
                        orig_name = getattr(tool, "_original_tool_name", None)
                        if isinstance(orig_name, str) and orig_name:
                            tool.name = orig_name
                            regen = getattr(tool, "_generate_description", None)
                            if callable(regen):
                                regen()
                    agent.tools = mcp_tools

                task = Task(
                    description=f"{history_block}Latest user request:\n{prompt}",
                    expected_output="A clear, accurate answer addressing the user's request.",
                    agent=agent,
                )
                crew = Crew(
                    agents=[agent],
                    tasks=[task],
                    process=Process.sequential,
                    verbose=False,
                    tracing=False,
                )

            output = crew.kickoff()
            reply_text = str(getattr(output, "raw", "") or "")
            history.append((prompt, reply_text))
            return output
        finally:
            _cleanup_mcp_servers(mcp_servers)

    async def send(
        self,
        prompt: str,
        *,
        session_id: str = "default",
        confirmed: bool = False,
    ) -> Any:
        del confirmed
        return await asyncio.to_thread(self._run_turn_sync, prompt, session_id)

    def reset(self, session_id: str | None = None) -> None:
        self._sessions.reset(session_id)

    def teardown(self) -> None:
        self._sessions.clear()
        self._llm_kwargs = None
        self._mcp_configs.clear()
        self._crew_builder = None


def create_agent(**kwargs: Any) -> CrewAIAdapter:
    return CrewAIAdapter(**kwargs)

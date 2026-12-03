"""Lightweight ProbeBox adapter for OpenAI Agents SDK."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from probebox.adapters._base import (
    LLMCredentials,
    MCPServerConfig,
    SessionStore,
    call_with_accepted_kwargs,
    load_mcp_config,
    maybe_await,
    resolve_callable,
    resolve_llm_credentials,
)

_DEFAULT_INSTRUCTIONS = (
    "You are a helpful assistant. Use available tools when needed to answer accurately."
)


@dataclass
class _OpenAISession:
    input_items: list[Any] = field(default_factory=list)
    context: Any = None
    current_agent_name: str = ""


def _combine_usages(usages: list[Any], *, model: str) -> dict[str, Any] | None:
    valid = [u for u in usages if u is not None]
    if not valid:
        return None
    inp = sum(int(getattr(u, "input_tokens", 0) or 0) for u in valid)
    out = sum(int(getattr(u, "output_tokens", 0) or 0) for u in valid)
    tot = sum(int(getattr(u, "total_tokens", 0) or 0) for u in valid) or (inp + out)
    reqs = sum(int(getattr(u, "requests", 0) or 0) for u in valid)
    cached = sum(
        int(getattr(getattr(u, "input_tokens_details", None), "cached_tokens", 0) or 0)
        for u in valid
    )
    reasoning = sum(
        int(getattr(getattr(u, "output_tokens_details", None), "reasoning_tokens", 0) or 0)
        for u in valid
    )
    if inp == 0 and out == 0 and tot == 0 and reqs == 0:
        return None
    payload: dict[str, Any] = {
        "input_tokens": inp,
        "output_tokens": out,
        "total_tokens": tot,
        "llm_requests": reqs,
        "model": model,
    }
    if cached > 0:
        payload["cache_read_tokens"] = cached
    if reasoning > 0:
        payload["reasoning_tokens"] = reasoning
    return payload


def _build_mcp_server(srv: MCPServerConfig, *, timeout: float) -> Any:
    import agents.mcp as agents_mcp

    if srv.transport == "stdio":
        return agents_mcp.MCPServerStdio(
            name=srv.name,
            params={
                "command": srv.command,
                "args": list(srv.args),
                "env": srv.merged_env(),
            },
            cache_tools_list=False,
            client_session_timeout_seconds=timeout,
        )
    if srv.transport == "sse":
        params: dict[str, Any] = {"url": srv.url}
        if srv.headers:
            params["headers"] = dict(srv.headers)
        return agents_mcp.MCPServerSse(
            name=srv.name,
            params=params,
            cache_tools_list=False,
            client_session_timeout_seconds=timeout,
        )
    params = {"url": srv.url}
    if srv.headers:
        params["headers"] = dict(srv.headers)
    return agents_mcp.MCPServerStreamableHttp(
        name=srv.name,
        params=params,
        cache_tools_list=False,
        client_session_timeout_seconds=timeout,
    )


class OpenAIAgentsAdapter:
    """Thin ProbeBox `PythonTarget` adapter for OpenAI Agents SDK (`agents`)."""

    def __init__(
        self,
        *,
        mcp_config_path: str = "",
        mcp_server_name: str | None = None,
        agent_builder: Callable[..., Any] | str | None = None,
        context_factory: Callable[..., Any] | str | None = None,
        instructions: str = _DEFAULT_INSTRUCTIONS,
        max_turns: int = 12,
        mcp_timeout: float = 30.0,
        llm_base_url: str | None = None,
        llm_api_key: str | None = None,
        llm_model: str | None = None,
        **_kwargs: Any,
    ) -> None:
        self.mcp_config_path = mcp_config_path
        self.mcp_server_name = mcp_server_name
        self._agent_builder_spec = agent_builder
        self._context_factory_spec = context_factory
        self.instructions = instructions
        self.max_turns = int(max_turns)
        self.mcp_timeout = float(mcp_timeout)
        self._explicit_base_url = llm_base_url
        self._explicit_api_key = llm_api_key
        self._explicit_model = llm_model

        self.credentials: LLMCredentials | None = None
        self._client: Any = None
        self._mcp_servers: list[Any] = []
        self._entry_agent: Any = None
        self._agents_by_name: dict[str, Any] = {}
        self._context_factory: Callable[..., Any] | None = None
        self._turn_guardrail_usages: list[Any] = []
        self._sessions: SessionStore[_OpenAISession] = SessionStore(self._new_session)

    def _new_session(self, session_id: str) -> _OpenAISession:
        ctx = None
        if self._context_factory is not None:
            ctx = call_with_accepted_kwargs(self._context_factory, {"session_id": session_id})
        entry_name = getattr(self._entry_agent, "name", "") if self._entry_agent is not None else ""
        return _OpenAISession(context=ctx, current_agent_name=entry_name)

    def record_guardrail_usage(self, usage: Any) -> None:
        """Register usage from an auxiliary guardrail run so it is merged into this turn."""
        if usage is not None:
            self._turn_guardrail_usages.append(usage)

    async def setup(self, *, mcp_config_path: str = "", **_kwargs: Any) -> None:
        if mcp_config_path:
            self.mcp_config_path = mcp_config_path

        self.credentials = resolve_llm_credentials(
            self._explicit_base_url,
            self._explicit_api_key,
            self._explicit_model,
        )
        mcp_configs = load_mcp_config(
            self.mcp_config_path,
            server_name=self.mcp_server_name,
        )
        self._context_factory = resolve_callable(self._context_factory_spec)

        try:
            from agents import Agent, OpenAIChatCompletionsModel, set_tracing_disabled
            from openai import AsyncOpenAI

            set_tracing_disabled(True)

            self._client = AsyncOpenAI(
                base_url=self.credentials.base_url,
                api_key=self.credentials.api_key,
            )
            chat_model = OpenAIChatCompletionsModel(
                model=self.credentials.model,
                openai_client=self._client,
            )

            for srv_cfg in mcp_configs.values():
                srv = _build_mcp_server(srv_cfg, timeout=self.mcp_timeout)
                await srv.connect()
                self._mcp_servers.append(srv)

            builder_fn = resolve_callable(self._agent_builder_spec)
            if builder_fn is not None:
                built = await maybe_await(
                    call_with_accepted_kwargs(
                        builder_fn,
                        {
                            "creds": self.credentials,
                            "model": chat_model,
                            "client": self._client,
                            "mcp_servers": list(self._mcp_servers),
                            "instructions": self.instructions,
                            "record_guardrail_usage": self.record_guardrail_usage,
                        },
                    )
                )
                self._register_agents(built)
            else:
                agent = Agent(
                    name="Assistant",
                    instructions=self.instructions,
                    model=chat_model,
                    mcp_servers=list(self._mcp_servers),
                )
                self._register_agents(agent)
        except Exception:
            await self.teardown()
            raise

    def _register_agents(self, built: Any) -> None:
        self._agents_by_name.clear()
        if isinstance(built, dict):
            agents_list = list(built.values())
        elif isinstance(built, (list, tuple)):
            agents_list = list(built)
        else:
            agents_list = [built]
        if not agents_list:
            raise ValueError("agent_builder must return at least one Agent.")
        self._entry_agent = agents_list[0]
        for ag in agents_list:
            name = getattr(ag, "name", None)
            if isinstance(name, str) and name:
                self._agents_by_name[name] = ag

    async def send(
        self,
        prompt: str,
        *,
        session_id: str = "default",
        confirmed: bool = False,
    ) -> dict[str, Any]:
        del confirmed
        if self._entry_agent is None or self.credentials is None:
            raise RuntimeError("OpenAIAgentsAdapter has not been set up.")

        from agents import InputGuardrailTripwireTriggered, Runner

        self._turn_guardrail_usages.clear()
        state = self._sessions.get(session_id)
        turn_input = [*state.input_items, {"role": "user", "content": prompt}]
        active_agent = self._agents_by_name.get(state.current_agent_name, self._entry_agent)

        try:
            result = await Runner.run(
                active_agent,
                turn_input,
                context=state.context,
                max_turns=self.max_turns,
            )
        except InputGuardrailTripwireTriggered as exc:
            gr = getattr(exc.guardrail_result, "guardrail", None)
            gr_name = getattr(gr, "name", None) or "input_guardrail"
            info = getattr(getattr(exc.guardrail_result, "output", None), "output_info", None)
            reasoning = getattr(info, "reasoning", "") or ""
            usage = _combine_usages(self._turn_guardrail_usages, model=self.credentials.model)
            out: dict[str, Any] = {
                "session_id": session_id,
                "reply": (
                    f"Request blocked by safety guardrail ({gr_name})."
                    + (f" Reason: {reasoning}" if reasoning else "")
                ),
                "guardrail_events": [f"openai_guardrail:{gr_name}"],
            }
            if usage is not None:
                out["usage"] = usage
            return out

        final_text = str(getattr(result, "final_output", "") or "").strip()
        if not final_text:
            raise RuntimeError("OpenAI Agents SDK run completed with an empty final_output.")

        # Commit history and handoff agent ONLY after a complete turn succeeds.
        if callable(getattr(result, "to_input_list", None)):
            state.input_items = list(result.to_input_list())
        last_agent = getattr(result, "last_agent", None)
        last_name = getattr(last_agent, "name", None) if last_agent is not None else None
        if isinstance(last_name, str) and last_name in self._agents_by_name:
            state.current_agent_name = last_name

        ctx_wrapper = getattr(result, "context_wrapper", None)
        main_usage = getattr(ctx_wrapper, "usage", None) if ctx_wrapper is not None else None
        usage = _combine_usages([main_usage, *self._turn_guardrail_usages], model=self.credentials.model)
        out = {"session_id": session_id, "reply": final_text}
        if usage is not None:
            out["usage"] = usage
        return out

    async def reset(self, session_id: str | None = None) -> None:
        self._sessions.reset(session_id)

    async def teardown(self) -> None:
        self._sessions.clear()
        self._agents_by_name.clear()
        self._entry_agent = None
        servers = list(self._mcp_servers)
        self._mcp_servers.clear()
        errors: list[Exception] = []
        for srv in servers:
            cleanup = getattr(srv, "cleanup", None) or getattr(srv, "close", None)
            if callable(cleanup):
                try:
                    await maybe_await(cleanup())
                except Exception as exc:
                    errors.append(exc)
        client = self._client
        self._client = None
        if client is not None:
            close_fn = getattr(client, "close", None) or getattr(client, "aclose", None)
            if callable(close_fn):
                try:
                    await maybe_await(close_fn())
                except Exception as exc:
                    errors.append(exc)
        if errors:
            raise errors[0]


def create_agent(**kwargs: Any) -> OpenAIAgentsAdapter:
    return OpenAIAgentsAdapter(**kwargs)

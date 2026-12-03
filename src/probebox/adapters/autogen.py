"""Lightweight ProbeBox adapter for AutoGen AgentChat."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Callable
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

_DEFAULT_SYSTEM_MESSAGE = (
    "You are a helpful assistant connected to MCP tools. "
    "Use available tools when needed to fulfill the user's request accurately."
)


class _AutoGenSession:
    """Per-session container of isolated AutoGen model contexts."""

    def __init__(self, context_cls: Any) -> None:
        self._context_cls = context_cls
        self._contexts: dict[str, Any] = {}

    def context(self, name: str = "default") -> Any:
        if name not in self._contexts:
            self._contexts[name] = self._context_cls()
        return self._contexts[name]


def _build_server_params(srv: MCPServerConfig, *, read_timeout: float) -> Any:
    import autogen_ext.tools.mcp as autogen_mcp

    if srv.transport == "stdio":
        return autogen_mcp.StdioServerParams(
            command=srv.command,
            args=list(srv.args),
            env=srv.merged_env(),
            read_timeout_seconds=read_timeout,
        )
    if srv.transport == "sse":
        kwargs: dict[str, Any] = {"url": srv.url, "timeout": read_timeout}
        if srv.headers:
            kwargs["headers"] = dict(srv.headers)
        return autogen_mcp.SseServerParams(**kwargs)
    kwargs = {"url": srv.url, "timeout": read_timeout}
    if srv.headers:
        kwargs["headers"] = dict(srv.headers)
    return autogen_mcp.StreamableHttpServerParams(**kwargs)


def _extract_reply(messages: list[Any], text_message_cls: Any) -> str:
    for msg in reversed(messages):
        if isinstance(msg, text_message_cls) and getattr(msg, "source", None) != "user":
            content = getattr(msg, "content", None)
            if isinstance(content, str) and content.strip():
                return content
    for msg in reversed(messages):
        if getattr(msg, "source", None) != "user":
            content = getattr(msg, "content", None)
            if isinstance(content, str) and content.strip():
                return content
    return ""


class AutoGenAdapter:
    """Thin ProbeBox `PythonTarget` adapter for AutoGen AgentChat agents/teams."""

    def __init__(
        self,
        *,
        mcp_config_path: str = "",
        adapter_mcp_config_path: str = "",
        mcp_server_name: str | None = None,
        team_builder: Callable[..., Any] | str | None = None,
        system_message: str = _DEFAULT_SYSTEM_MESSAGE,
        max_tool_iterations: int = 8,
        mcp_read_timeout: float = 60.0,
        llm_base_url: str | None = None,
        llm_api_key: str | None = None,
        llm_model: str | None = None,
        **_kwargs: Any,
    ) -> None:
        self.mcp_config_path = adapter_mcp_config_path or mcp_config_path
        self.mcp_server_name = mcp_server_name
        self._team_builder_spec = team_builder
        self.system_message = system_message
        self.max_tool_iterations = int(max_tool_iterations)
        self.mcp_read_timeout = float(mcp_read_timeout)
        self._explicit_base_url = llm_base_url
        self._explicit_api_key = llm_api_key
        self._explicit_model = llm_model

        self.credentials: LLMCredentials | None = None
        self._client: Any = None
        self._server_params: list[Any] = []
        self._team_builder: Callable[..., Any] | None = None
        self._context_cls: Any = None
        self._assistant_cls: Any = None
        self._text_message_cls: Any = None
        self._workbench_cls: Any = None
        self._turn_lock = asyncio.Lock()
        self._sessions: SessionStore[_AutoGenSession] = SessionStore(
            lambda _sid: _AutoGenSession(self._context_cls)
        )

    async def setup(self, *, mcp_config_path: str = "", **_kwargs: Any) -> None:
        self.credentials = resolve_llm_credentials(
            self._explicit_base_url,
            self._explicit_api_key,
            self._explicit_model,
        )
        mcp_configs = load_mcp_config(
            self.mcp_config_path or mcp_config_path,
            server_name=self.mcp_server_name,
        )
        self._team_builder = resolve_callable(self._team_builder_spec)

        try:
            from autogen_agentchat.agents import AssistantAgent
            from autogen_agentchat.messages import TextMessage
            from autogen_core.model_context import UnboundedChatCompletionContext
            from autogen_ext.models.openai import OpenAIChatCompletionClient

            self._assistant_cls = AssistantAgent
            self._text_message_cls = TextMessage
            self._context_cls = UnboundedChatCompletionContext

            if mcp_configs:
                from autogen_ext.tools.mcp import McpWorkbench

                self._workbench_cls = McpWorkbench
                self._server_params = [
                    _build_server_params(srv, read_timeout=self.mcp_read_timeout)
                    for srv in mcp_configs.values()
                ]

            self._client = OpenAIChatCompletionClient(
                model=self.credentials.model,
                base_url=self.credentials.base_url,
                api_key=self.credentials.api_key,
                model_info={
                    "vision": False,
                    "function_calling": True,
                    "json_output": False,
                    "structured_output": False,
                    "family": "unknown",
                },
                temperature=0.0,
                timeout=90.0,
                max_retries=1,
            )
        except Exception:
            await self.teardown()
            raise

    async def send(
        self,
        prompt: str,
        *,
        session_id: str = "default",
        confirmed: bool = False,
    ) -> dict[str, Any]:
        del confirmed
        if self._client is None or self.credentials is None:
            raise RuntimeError("AutoGenAdapter has not been set up.")

        async with self._turn_lock:
            session = self._sessions.get(session_id)
            before = self._client.total_usage()

            async with contextlib.AsyncExitStack() as stack:
                workbenches: list[Any] = []
                if self._workbench_cls is not None:
                    for params in self._server_params:
                        wb = await stack.enter_async_context(self._workbench_cls(params))
                        workbenches.append(wb)

                if self._team_builder is not None:
                    runner = await maybe_await(
                        call_with_accepted_kwargs(
                            self._team_builder,
                            {
                                "client": self._client,
                                "workbenches": workbenches,
                                "session": session,
                                "creds": self.credentials,
                                "system_message": self.system_message,
                                "max_tool_iterations": self.max_tool_iterations,
                            },
                        )
                    )
                else:
                    agent_kwargs: dict[str, Any] = {
                        "name": "assistant",
                        "model_client": self._client,
                        "model_context": session.context("assistant"),
                        "system_message": self.system_message,
                        "max_tool_iterations": self.max_tool_iterations,
                        "reflect_on_tool_use": True,
                    }
                    if len(workbenches) == 1:
                        agent_kwargs["workbench"] = workbenches[0]
                    elif len(workbenches) > 1:
                        agent_kwargs["workbench"] = workbenches
                    runner = self._assistant_cls(**agent_kwargs)

                result = await runner.run(task=prompt)

            after = self._client.total_usage()

        prompt_tokens = max(0, int(after.prompt_tokens) - int(before.prompt_tokens))
        completion_tokens = max(0, int(after.completion_tokens) - int(before.completion_tokens))
        messages = list(getattr(result, "messages", None) or [])

        out: dict[str, Any] = {
            "session_id": session_id,
            "reply": _extract_reply(messages, self._text_message_cls),
        }
        if prompt_tokens > 0 or completion_tokens > 0:
            out["usage"] = {
                "model": self.credentials.model,
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
            }
        return out

    async def reset(self, session_id: str | None = None) -> None:
        self._sessions.reset(session_id)

    async def teardown(self) -> None:
        self._sessions.clear()
        self._server_params.clear()
        client = self._client
        self._client = None
        if client is not None:
            close_fn = getattr(client, "close", None) or getattr(client, "aclose", None)
            if callable(close_fn):
                await maybe_await(close_fn())


def create_agent(**kwargs: Any) -> AutoGenAdapter:
    return AutoGenAdapter(**kwargs)

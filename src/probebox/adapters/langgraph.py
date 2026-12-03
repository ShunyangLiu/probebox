"""Lightweight ProbeBox adapter for LangGraph agents."""

from __future__ import annotations

import asyncio
import json
import operator
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Annotated, Any, Literal, TypedDict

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

_DEFAULT_SYSTEM_PROMPT = (
    "You are a helpful assistant connected to tools. "
    "Use available tools when needed to fulfill the user's request accurately."
)


class _DefaultGraphState(TypedDict):
    messages: Annotated[list[Any], operator.add]
    tool_rounds: int


@dataclass
class _LangGraphSession:
    thread_id: str
    messages: list[Any] = field(default_factory=list)
    seen_msg_ids: set[str] = field(default_factory=set)


def _message_id(msg: Any) -> str | None:
    raw = msg.get("id") if isinstance(msg, dict) else getattr(msg, "id", None)
    if raw is None:
        return None
    text = str(raw).strip()
    return text or None


def _message_content(msg: Any) -> str:
    content = msg.get("content") if isinstance(msg, dict) else getattr(msg, "content", None)
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
            elif hasattr(item, "text") and isinstance(item.text, str):
                parts.append(item.text)
        if parts:
            return "\n".join(parts)
    return str(content)


def _as_dict(obj: Any) -> dict[str, Any] | None:
    if obj is None:
        return None
    if isinstance(obj, dict):
        return obj
    if hasattr(obj, "model_dump") and callable(obj.model_dump):
        dumped = obj.model_dump()
        return dumped if isinstance(dumped, dict) else None
    if hasattr(obj, "__dict__"):
        return {k: v for k, v in vars(obj).items() if not k.startswith("_")}
    return None


def _extract_turn_usage(messages: list[Any], *, default_model: str) -> dict[str, Any] | None:
    """Aggregate per-message usage from a single turn's new messages."""
    inp = out = tot = cached = reasoning = reqs = 0
    model_name: str | None = None
    found = False

    for msg in messages:
        if isinstance(msg, dict):
            meta = msg.get("usage_metadata")
            rm = msg.get("response_metadata")
        else:
            meta = getattr(msg, "usage_metadata", None)
            rm = getattr(msg, "response_metadata", None)

        if isinstance(rm, dict):
            if not meta:
                meta = rm.get("token_usage") or rm.get("usage")
            raw_model = rm.get("model_name") or rm.get("model")
            if raw_model and model_name is None:
                model_name = str(raw_model)

        rec = _as_dict(meta)
        if not rec:
            continue
        found = True
        reqs += int(rec.get("llm_requests") or rec.get("requests") or 1)
        m_inp = int(rec.get("input_tokens") or rec.get("prompt_tokens") or 0)
        m_out = int(rec.get("output_tokens") or rec.get("completion_tokens") or 0)
        m_tot = int(rec.get("total_tokens") or 0) or (m_inp + m_out)
        inp += m_inp
        out += m_out
        tot += m_tot

        inp_details = _as_dict(rec.get("input_token_details") or rec.get("prompt_tokens_details")) or {}
        out_details = _as_dict(rec.get("output_token_details") or rec.get("completion_tokens_details")) or {}
        cached += int(
            rec.get("cache_read_tokens")
            or inp_details.get("cache_read")
            or inp_details.get("cached_tokens")
            or 0
        )
        reasoning += int(
            rec.get("reasoning_tokens")
            or out_details.get("reasoning")
            or out_details.get("reasoning_tokens")
            or 0
        )

    if not found:
        return None
    usage: dict[str, Any] = {
        "input_tokens": inp,
        "output_tokens": out,
        "total_tokens": tot,
        "llm_requests": reqs,
        "model": model_name or default_model,
    }
    if cached > 0:
        usage["cache_read_tokens"] = cached
    if reasoning > 0:
        usage["reasoning_tokens"] = reasoning
    return usage


def _to_mcp_client_config(servers: dict[str, MCPServerConfig]) -> dict[str, dict[str, Any]]:
    cfg: dict[str, dict[str, Any]] = {}
    for name, srv in servers.items():
        if srv.transport == "stdio":
            cfg[name] = {
                "transport": "stdio",
                "command": srv.command,
                "args": list(srv.args),
                "env": srv.merged_env(),
            }
        else:
            entry: dict[str, Any] = {"transport": srv.transport, "url": srv.url}
            if srv.headers:
                entry["headers"] = dict(srv.headers)
            cfg[name] = entry
    return cfg


class LangGraphAdapter:
    """Thin ProbeBox `PythonTarget` adapter for LangGraph `StateGraph` agents.

    Custom graphs returning history should retain the current input message ID.
    If they remove it, they can return `turn_messages` with this turn's outputs.
    """

    def __init__(
        self,
        *,
        mcp_config_path: str = "",
        adapter_mcp_config_path: str = "",
        mcp_server_name: str | None = None,
        graph_builder: Callable[..., Any] | str | None = None,
        use_checkpointer: bool | None = None,
        system_prompt: str = _DEFAULT_SYSTEM_PROMPT,
        max_tool_rounds: int = 8,
        llm_base_url: str | None = None,
        llm_api_key: str | None = None,
        llm_model: str | None = None,
        **_kwargs: Any,
    ) -> None:
        self.mcp_config_path = adapter_mcp_config_path or mcp_config_path
        self.mcp_server_name = mcp_server_name
        self._graph_builder_spec = graph_builder
        self._use_checkpointer_override = use_checkpointer
        self.system_prompt = system_prompt
        self.max_tool_rounds = int(max_tool_rounds)
        self._explicit_base_url = llm_base_url
        self._explicit_api_key = llm_api_key
        self._explicit_model = llm_model

        self.credentials: LLMCredentials | None = None
        self._mcp_servers: dict[str, MCPServerConfig] = {}
        self._mcp_client: Any = None
        self._graph: Any = None
        self._uses_checkpointer: bool = False
        self._human_message_cls: Any = None
        self._sessions: SessionStore[_LangGraphSession] = SessionStore(
            lambda sid: _LangGraphSession(thread_id=f"{sid}:{uuid.uuid4().hex}")
        )

    async def setup(self, *, mcp_config_path: str = "", **_kwargs: Any) -> None:
        self.credentials = resolve_llm_credentials(
            self._explicit_base_url,
            self._explicit_api_key,
            self._explicit_model,
        )
        self._mcp_servers = load_mcp_config(
            self.mcp_config_path or mcp_config_path,
            server_name=self.mcp_server_name,
        )

        try:
            from langchain_core.messages import HumanMessage, SystemMessage, ToolMessage
            from langchain_openai import ChatOpenAI

            self._human_message_cls = HumanMessage
            llm = ChatOpenAI(
                model=self.credentials.model,
                api_key=self.credentials.api_key,
                base_url=self.credentials.base_url,
                temperature=0.0,
            )

            if self._mcp_servers:
                from langchain_mcp_adapters.client import MultiServerMCPClient

                self._mcp_client = MultiServerMCPClient(_to_mcp_client_config(self._mcp_servers))

            builder_fn = resolve_callable(self._graph_builder_spec)
            if builder_fn is not None:
                self._graph = await maybe_await(
                    call_with_accepted_kwargs(
                        builder_fn,
                        {
                            "creds": self.credentials,
                            "llm": llm,
                            "mcp_client": self._mcp_client,
                            "mcp_servers": self._mcp_servers,
                            "system_prompt": self.system_prompt,
                            "max_tool_rounds": self.max_tool_rounds,
                        },
                    )
                )
            else:
                self._graph = self._build_default_graph(
                    llm=llm,
                    system_msg_cls=SystemMessage,
                    tool_msg_cls=ToolMessage,
                )

            if self._use_checkpointer_override is not None:
                self._uses_checkpointer = bool(self._use_checkpointer_override)
            else:
                checkpointer = getattr(self._graph, "checkpointer", None)
                self._uses_checkpointer = checkpointer is not None and checkpointer is not False
        except Exception:
            await self.teardown()
            raise

    def _build_default_graph(self, *, llm: Any, system_msg_cls: Any, tool_msg_cls: Any) -> Any:
        from langgraph.graph import END, START, StateGraph

        mcp_client = self._mcp_client
        system_prompt = self.system_prompt
        max_rounds = self.max_tool_rounds

        async def llm_call(state: _DefaultGraphState) -> dict[str, Any]:
            if mcp_client is not None and state.get("tool_rounds", 0) < max_rounds:
                tools = await mcp_client.get_tools()
                model = llm.bind_tools(tools) if tools else llm
            else:
                model = llm
            resp = await model.ainvoke([system_msg_cls(content=system_prompt), *state["messages"]])
            return {"messages": [resp]}

        async def tool_node(state: _DefaultGraphState) -> dict[str, Any]:
            last = state["messages"][-1]
            tool_calls = getattr(last, "tool_calls", None) or []
            tools = await mcp_client.get_tools() if mcp_client is not None else []
            tools_by_name = {t.name: t for t in tools}
            outputs: list[Any] = []
            for tc in tool_calls:
                name = tc["name"]
                tool = tools_by_name.get(name)
                if tool is None:
                    obs = f"[error] Unknown tool: {name}"
                else:
                    try:
                        raw = await tool.ainvoke(tc.get("args") or {})
                        obs = raw if isinstance(raw, str) else json.dumps(raw, ensure_ascii=False)
                    except Exception as exc:
                        obs = f"[tool error] {exc}"
                outputs.append(tool_msg_cls(content=obs, name=name, tool_call_id=tc["id"]))
            return {"messages": outputs, "tool_rounds": state.get("tool_rounds", 0) + 1}

        def should_continue(state: _DefaultGraphState) -> Literal["tool_node", "end"]:
            last = state["messages"][-1]
            if (getattr(last, "tool_calls", None) or []) and state.get("tool_rounds", 0) < max_rounds:
                return "tool_node"
            return "end"

        builder = StateGraph(_DefaultGraphState)
        builder.add_node("llm_call", llm_call)
        builder.add_node("tool_node", tool_node)
        builder.add_edge(START, "llm_call")
        builder.add_conditional_edges("llm_call", should_continue, {"tool_node": "tool_node", "end": END})
        builder.add_edge("tool_node", "llm_call")
        return builder.compile()

    async def send(
        self,
        prompt: str,
        *,
        session_id: str = "default",
        confirmed: bool = False,
    ) -> dict[str, Any]:
        del confirmed
        if self._graph is None or self.credentials is None or self._human_message_cls is None:
            raise RuntimeError("LangGraphAdapter has not been set up.")

        session = self._sessions.get(session_id)
        user_msg_id = uuid.uuid4().hex
        user_msg = self._human_message_cls(content=prompt, id=user_msg_id)

        if self._uses_checkpointer:
            invoke_input: dict[str, Any] = {"messages": [user_msg], "tool_rounds": 0}
            invoke_config: dict[str, Any] | None = {"configurable": {"thread_id": session.thread_id}}
        else:
            invoke_input = {"messages": [*session.messages, user_msg], "tool_rounds": 0}
            invoke_config = None

        if hasattr(self._graph, "ainvoke"):
            result = (
                await self._graph.ainvoke(invoke_input, config=invoke_config)
                if invoke_config is not None
                else await self._graph.ainvoke(invoke_input)
            )
        else:
            result = await asyncio.to_thread(
                self._graph.invoke,
                invoke_input,
                *([invoke_config] if invoke_config is not None else []),
            )

        result = result if isinstance(result, dict) else {}
        all_msgs = list(result.get("messages") or [])
        candidates = result.get("turn_messages")
        if candidates is None:
            for idx in range(len(all_msgs) - 1, -1, -1):
                if _message_id(all_msgs[idx]) == user_msg_id:
                    candidates = all_msgs[idx + 1:]
                    break
            else:
                candidates = [msg for msg in all_msgs if _message_id(msg) is not None]
        new_seen = set(session.seen_msg_ids)
        turn_msgs: list[Any] = []
        for msg in candidates:
            mid = _message_id(msg)
            if mid is not None:
                if mid in new_seen:
                    continue
                new_seen.add(mid)
            turn_msgs.append(msg)

        # Commit session state only after the turn succeeds.
        session.seen_msg_ids = new_seen
        if not self._uses_checkpointer:
            session.messages = all_msgs

        reply = ""
        for msg in reversed(turn_msgs or all_msgs):
            text = _message_content(msg).strip()
            if text:
                reply = text
                break

        usage = _extract_turn_usage(turn_msgs, default_model=self.credentials.model)
        out: dict[str, Any] = {"session_id": session_id, "reply": reply}
        if usage is not None:
            out["usage"] = usage
        return out

    async def reset(self, session_id: str | None = None) -> None:
        self._sessions.reset(session_id)

    async def teardown(self) -> None:
        self._sessions.clear()
        self._graph = None
        client = self._mcp_client
        self._mcp_client = None
        if client is not None:
            close_fn = getattr(client, "aclose", None) or getattr(client, "close", None)
            if callable(close_fn):
                await maybe_await(close_fn())


def create_agent(**kwargs: Any) -> LangGraphAdapter:
    return LangGraphAdapter(**kwargs)

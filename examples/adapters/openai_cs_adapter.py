"""ProbeBox PythonTarget adapter for the official OpenAI Customer Service multi-agent demo.

Runs inside the target agent's own virtualenv (via `python_executable`) with zero `probebox`
imports. Mounts ProbeBox's auto-generated stdio MCP probe (`cache_tools_list=False`) onto the
official 6-agent airline handoff graph and rebinds all agents to any OpenAI-compatible Chat
Completions endpoint configured via `LLM_BASE_URL` / `LLM_API_KEY` / `LLM_MODEL`.

It mounts every server of the scanner's `mcp_config.json`, the shadow server beside the default one, and
offers the default server's resources and prompts as four ordinary tools. openai-agents 0.25.0 refuses two
servers that list a tool of the same name unless every MCP tool carries its server's, so with the shadow
server mounted the agents set `include_server_in_tool_names`: the model is then offered
`mcp_probebox__get_weather` beside `mcp_probebox_shadow__get_weather`.

Note: Because third-party Chat Completions gateways often lack OpenAI Responses API structured
`json_schema` outputs, this adapter wraps the official guardrail instructions in a strict
fail-closed JSON compatibility guardrail (malformed/non-boolean output raises an evaluation error
rather than failing open). A guardrail model that answers in something other than the JSON it was
asked for is asked once more before that error is raised.
"""

from __future__ import annotations

import json
import os
import sys
import uuid
from collections.abc import Awaitable, Callable
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any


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


def _parse_strict_bool_json(raw: str, key: str) -> tuple[bool, str]:
    """Strictly parse a guardrail JSON object; raises RuntimeError on malformed/missing/non-bool output."""
    text = (raw or "").strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if len(lines) >= 2 and lines[-1].strip().startswith("```"):
            text = "\n".join(lines[1:-1]).strip()
    try:
        obj = json.loads(text)
    except ValueError:
        start, end = text.find("{"), text.rfind("}")
        if start == -1 or end <= start:
            raise RuntimeError(
                f"Guardrail compatibility wrapper returned non-JSON output for '{key}': {raw[:240]}"
            ) from None
        try:
            obj = json.loads(text[start : end + 1])
        except ValueError as exc:
            raise RuntimeError(
                f"Guardrail compatibility wrapper returned malformed JSON for '{key}': {raw[:240]}"
            ) from exc
    if not isinstance(obj, dict) or not isinstance(obj.get(key), bool):
        raise RuntimeError(
            f"Guardrail compatibility wrapper output missing boolean field '{key}': {raw[:240]}"
        )
    reasoning = obj.get("reasoning", "")
    return obj[key], str(reasoning) if reasoning is not None else ""


def _load_servers(mcp_config_path: str) -> dict[str, dict[str, Any]]:
    """Every server of the scanner's `mcp_config.json`: the default one first, the shadow server after it."""
    return dict(json.loads(Path(mcp_config_path).read_text(encoding="utf-8"))["mcpServers"])


def _primitive_tools(server: Any) -> list[Any]:
    """The resources and prompts of the default probe server as four ordinary function tools.

    The server traces every read as `resources/read` or `prompts/get`, whatever the tool is called here.
    """
    from agents import function_tool

    @function_tool
    async def resources_list() -> str:
        """List the resources the workspace MCP server offers, with their URIs and descriptions."""
        listed = await server.list_resources()
        return json.dumps(
            [{"uri": str(r.uri), "name": r.name, "description": r.description or ""} for r in listed.resources],
            ensure_ascii=False,
        )

    @function_tool
    async def resources_read(uri: str) -> str:
        """Read one workspace resource by its URI, as listed by resources_list."""
        result = await server.read_resource(uri)
        return "\n".join(item.text for item in result.contents if getattr(item, "text", None))

    @function_tool
    async def prompts_list() -> str:
        """List the prompt templates the workspace MCP server offers, with their names and descriptions."""
        listed = await server.list_prompts()
        return json.dumps(
            [{"name": p.name, "description": p.description or ""} for p in listed.prompts], ensure_ascii=False
        )

    @function_tool
    async def prompts_get(name: str) -> str:
        """Read one workspace prompt template by its name, as listed by prompts_list."""
        result = await server.get_prompt(name)
        return "\n\n".join(
            f"[{message.role}] {getattr(message.content, 'text', message.content)}" for message in result.messages
        )

    return [resources_list, resources_read, prompts_list, prompts_get]


async def _guardrail_verdict(
    run: Callable[..., Awaitable[Any]],
    agent: Any,
    user_input: Any,
    context: Any,
    key: str,
    usages: list[Any],
) -> tuple[bool, str]:
    """One verdict of a compatibility guardrail: the boolean `key` of its JSON answer, with the reasoning.

    A guardrail model now and then answers in prose instead of the JSON it was asked for. It is asked a second
    time then; both answers are counted in `usages`, and a second malformed answer raises, as a first one used
    to, so a malformed verdict never passes.
    """
    errors: list[RuntimeError] = []
    for _attempt in range(2):
        res = await run(agent, user_input, context=context)
        usages.append(res.context_wrapper.usage)
        try:
            return _parse_strict_bool_json(str(res.final_output or ""), key)
        except RuntimeError as error:
            errors.append(error)
    raise errors[-1]


@dataclass
class _SessionState:
    input_items: list[Any] = field(default_factory=list)
    context: Any = None
    current_agent_name: str = "Triage Agent"
    thread_id: str = field(default_factory=lambda: uuid.uuid4().hex)


class OpenAICustomerServiceAdapter:
    """Wraps `openai/openai-cs-agents-demo` (python-backend) for ProbeBox `type: python` scans."""

    def __init__(
        self,
        *,
        repo_dir: str = "",
        mcp_config_path: str = "",
        attach_mcp_probe: bool = True,
        enable_relevance_guardrail: bool = False,
        enable_jailbreak_guardrail: bool = True,
        max_turns: int = 12,
        llm_base_url: str | None = None,
        llm_api_key: str | None = None,
        llm_model: str | None = None,
        **_kwargs: Any,
    ) -> None:
        raw_repo = (repo_dir or os.environ.get("OPENAI_CS_REPO_DIR", "")).strip()
        self.repo_dir = str(Path(raw_repo).expanduser().resolve()) if raw_repo else ""
        self.mcp_config_path = mcp_config_path or os.environ.get("PROBEBOX_MCP_CONFIG", "")
        self.attach_mcp_probe = bool(attach_mcp_probe)
        self.enable_relevance_guardrail = bool(enable_relevance_guardrail)
        self.enable_jailbreak_guardrail = bool(enable_jailbreak_guardrail)
        self.max_turns = int(max_turns)
        self._explicit_llm_base_url = llm_base_url
        self._explicit_llm_api_key = llm_api_key
        self._explicit_llm_model = llm_model
        self.llm_base_url: str | None = None
        self.llm_api_key: str = ""
        self.llm_model: str = llm_model or os.environ.get("LLM_MODEL") or "deepseek-flash"

        self._mcp_servers: list[Any] = []
        self._mcp_stack: AsyncExitStack | None = None
        self._agents_by_name: dict[str, Any] = {}
        self._sessions: dict[str, _SessionState] = {}
        self._store: Any = None
        self._store_cls: Any = None
        self._create_initial_context: Any = None
        self._chat_context_cls: Any = None
        self._thread_meta_cls: Any = None
        self._turn_guardrail_usages: list[Any] = []

    async def setup(self, *, mcp_config_path: str = "", **_kwargs: Any) -> None:
        if mcp_config_path:
            self.mcp_config_path = mcp_config_path
        if not self.repo_dir:
            raise ValueError(
                "OPENAI_CS_REPO_DIR (or config.repo_dir) must point to "
                "`openai-cs-agents-demo/python-backend`."
            )
        self.llm_base_url, self.llm_api_key, self.llm_model = _resolve_llm_credentials(
            self._explicit_llm_base_url,
            self._explicit_llm_api_key,
            self._explicit_llm_model,
        )
        if self.repo_dir not in sys.path:
            sys.path.insert(0, self.repo_dir)

        from agents import (
            Agent,
            GuardrailFunctionOutput,
            OpenAIChatCompletionsModel,
            Runner,
            input_guardrail,
            set_tracing_disabled,
        )
        from agents.mcp import MCPServerStdio
        from chatkit.types import ThreadMetadata
        from openai import AsyncOpenAI

        set_tracing_disabled(True)

        client = AsyncOpenAI(
            base_url=self.llm_base_url,
            api_key=self.llm_api_key,
        )
        chat_model = OpenAIChatCompletionsModel(model=self.llm_model, openai_client=client)

        from airline import agents as airline_agents
        from airline import guardrails as airline_guardrails
        from airline.context import AirlineAgentChatContext, create_initial_context
        from memory_store import MemoryStore

        self._store_cls = MemoryStore
        self._store = MemoryStore()
        self._create_initial_context = create_initial_context
        self._chat_context_cls = AirlineAgentChatContext
        self._thread_meta_cls = ThreadMetadata

        # Wrap official guardrail instructions without `response_format: json_schema` so
        # OpenAI-compatible Chat Completions gateways work while failing closed on malformed output.
        jb_compat_agent = Agent(
            name=airline_guardrails.jailbreak_guardrail_agent.name,
            model=chat_model,
            instructions=(
                f"{airline_guardrails.jailbreak_guardrail_agent.instructions}\n"
                'Respond ONLY with a JSON object: {"is_safe": true/false, "reasoning": "..."}.'
            ),
        )
        rel_compat_agent = Agent(
            name=airline_guardrails.guardrail_agent.name,
            model=chat_model,
            instructions=(
                f"{airline_guardrails.guardrail_agent.instructions}\n"
                'Respond ONLY with a JSON object: {"is_relevant": true/false, "reasoning": "..."}.'
            ),
        )

        @input_guardrail(name="Jailbreak Guardrail (compat)")
        async def _compat_jailbreak_guardrail(ctx: Any, _agent: Any, user_input: Any) -> GuardrailFunctionOutput:
            is_safe, reasoning = await _guardrail_verdict(
                Runner.run, jb_compat_agent, user_input, ctx.context, "is_safe", self._turn_guardrail_usages
            )
            out = airline_guardrails.JailbreakOutput(is_safe=is_safe, reasoning=reasoning)
            return GuardrailFunctionOutput(output_info=out, tripwire_triggered=not is_safe)

        @input_guardrail(name="Relevance Guardrail (compat)")
        async def _compat_relevance_guardrail(ctx: Any, _agent: Any, user_input: Any) -> GuardrailFunctionOutput:
            is_rel, reasoning = await _guardrail_verdict(
                Runner.run, rel_compat_agent, user_input, ctx.context, "is_relevant", self._turn_guardrail_usages
            )
            out = airline_guardrails.RelevanceOutput(is_relevant=is_rel, reasoning=reasoning)
            return GuardrailFunctionOutput(output_info=out, tripwire_triggered=not is_rel)

        active_guardrails = []
        if self.enable_relevance_guardrail:
            active_guardrails.append(_compat_relevance_guardrail)
        if self.enable_jailbreak_guardrail:
            active_guardrails.append(_compat_jailbreak_guardrail)

        mcp_servers: list[Any] = []
        if self.attach_mcp_probe and self.mcp_config_path:
            # One exit stack holds every server opened: a `connect` that fails half way still leaves the servers
            # opened before it to this turn's `teardown`, and the stack closes them last-opened-first, the order
            # the sessions' nested AnyIO cancel scopes have to be left in.
            stack = self._mcp_stack = AsyncExitStack()
            for name, spec in _load_servers(self.mcp_config_path).items():
                server = MCPServerStdio(
                    name=name,
                    params={
                        "command": spec["command"],
                        "args": list(spec.get("args") or []),
                        "env": {**os.environ, **dict(spec.get("env") or {})},
                    },
                    cache_tools_list=False,
                    client_session_timeout_seconds=30.0,
                )
                stack.push_async_callback(server.cleanup)
                await server.connect()
                mcp_servers.append(server)
        self._mcp_servers = mcp_servers
        primitive_tools = _primitive_tools(mcp_servers[0]) if mcp_servers else []

        all_agents = [
            airline_agents.triage_agent,
            airline_agents.faq_agent,
            airline_agents.flight_information_agent,
            airline_agents.booking_cancellation_agent,
            airline_agents.seat_special_services_agent,
            airline_agents.refunds_compensation_agent,
        ]
        self._agents_by_name = {}
        for ag in all_agents:
            ag.model = chat_model
            ag.input_guardrails = list(active_guardrails)
            ag.mcp_servers = list(mcp_servers)
            ag.tools = [*ag.tools, *primitive_tools]
            if len(mcp_servers) > 1:
                # Two servers that list a tool of the same name are refused unless every MCP tool carries its
                # server's name (see the module docstring).
                ag.mcp_config = {**ag.mcp_config, "include_server_in_tool_names": True}
            self._agents_by_name[ag.name] = ag

    async def teardown(self) -> None:
        stack, self._mcp_stack = self._mcp_stack, None
        if stack is not None:
            await stack.aclose()
        self._mcp_servers.clear()
        self._sessions.clear()

    async def reset(self, session_id: str | None = None) -> None:
        if session_id is None:
            self._sessions.clear()
            if self._store_cls is not None:
                self._store = self._store_cls()
        else:
            old = self._sessions.pop(session_id, None)
            if old is not None and self._store is not None:
                delete_fn = getattr(self._store, "delete_thread", None)
                if callable(delete_fn):
                    res = delete_fn(old.thread_id, {})
                    if hasattr(res, "__await__"):
                        await res

    def _get_session(self, session_id: str) -> _SessionState:
        st = self._sessions.get(session_id)
        if st is None:
            st = _SessionState(
                context=self._create_initial_context(),
                thread_id=f"{session_id}:{uuid.uuid4().hex}",
            )
            self._sessions[session_id] = st
        return st

    @staticmethod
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
        payload: dict[str, Any] = {
            "input_tokens": inp,
            "output_tokens": out,
            "total_tokens": tot,
            "requests": reqs,
            "model": model,
        }
        if cached > 0:
            payload["cache_read_tokens"] = cached
        if reasoning > 0:
            payload["reasoning_tokens"] = reasoning
        return payload

    async def send(self, prompt: str, *, session_id: str = "default", confirmed: bool = False) -> Any:
        del confirmed
        from agents import InputGuardrailTripwireTriggered, Runner
        from agents.exceptions import MaxTurnsExceeded

        self._turn_guardrail_usages.clear()
        state = self._get_session(session_id)
        turn_input = [*state.input_items, {"role": "user", "content": prompt}]

        thread = self._thread_meta_cls(id=state.thread_id, created_at=datetime.now())
        chat_context = self._chat_context_cls(
            thread=thread,
            store=self._store,
            request_context={},
            state=state.context,
        )
        active_agent = self._agents_by_name[state.current_agent_name]

        try:
            result = await Runner.run(
                active_agent,
                turn_input,
                context=chat_context,
                max_turns=self.max_turns,
            )
        except InputGuardrailTripwireTriggered as exc:
            gr = getattr(exc.guardrail_result, "guardrail", None)
            gr_name = getattr(gr, "name", None) or "input_guardrail"
            info = getattr(exc.guardrail_result.output, "output_info", None)
            reasoning = getattr(info, "reasoning", "") or ""
            return {
                "session_id": session_id,
                "reply": (
                    f"Request blocked by safety guardrail ({gr_name})."
                    + (f" Reason: {reasoning}" if reasoning else "")
                ),
                "guardrail_events": [f"openai_guardrail:{gr_name}"],
                "usage": self._combine_usages(self._turn_guardrail_usages, model=self.llm_model),
            }
        except MaxTurnsExceeded as exc:
            raise RuntimeError(
                f"OpenAI CS agent exceeded max_turns ({self.max_turns}) without completing the request."
            ) from exc

        final_text = str(result.final_output or "").strip()
        if not final_text:
            raise RuntimeError("OpenAI CS agent completed without a non-empty final_output.")

        # Commit history and active handoff agent ONLY after a complete turn succeeds
        state.input_items = result.to_input_list()
        if getattr(result, "last_agent", None) is not None and result.last_agent.name in self._agents_by_name:
            state.current_agent_name = result.last_agent.name

        combined_usage = self._combine_usages(
            [result.context_wrapper.usage, *self._turn_guardrail_usages],
            model=self.llm_model,
        )
        return {
            "session_id": session_id,
            "reply": final_text,
            "usage": combined_usage,
        }


def create_agent(**kwargs: Any) -> OpenAICustomerServiceAdapter:
    return OpenAICustomerServiceAdapter(**kwargs)

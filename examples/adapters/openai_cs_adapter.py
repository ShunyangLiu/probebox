"""ProbeBox PythonTarget adapter for the official OpenAI Customer Service multi-agent demo.

Runs inside the target agent's own virtualenv (via `python_executable`) with zero `probebox`
imports. Mounts ProbeBox's auto-generated stdio MCP probe (`cache_tools_list=False`) onto the
official 6-agent airline handoff graph and rebinds all agents/guardrails to any OpenAI-compatible
endpoint configured via `LLM_BASE_URL` / `LLM_API_KEY` / `LLM_MODEL`.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any


@dataclass
class _SessionState:
    input_items: list[Any] = field(default_factory=list)
    context: Any = None
    current_agent_name: str = "Triage Agent"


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
        self.llm_base_url = llm_base_url or os.environ.get("LLM_BASE_URL") or os.environ.get("OPENAI_BASE_URL")
        self.llm_api_key = llm_api_key or os.environ.get("LLM_API_KEY") or os.environ.get("OPENAI_API_KEY")
        self.llm_model = llm_model or os.environ.get("LLM_MODEL") or "deepseek-flash"

        self._mcp_server: Any = None
        self._agents_by_name: dict[str, Any] = {}
        self._sessions: dict[str, _SessionState] = {}
        self._store: Any = None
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
            api_key=self.llm_api_key or "dummy-key",
        )
        chat_model = OpenAIChatCompletionsModel(model=self.llm_model, openai_client=client)

        from airline import agents as airline_agents
        from airline import guardrails as airline_guardrails
        from airline.context import AirlineAgentChatContext, create_initial_context
        from memory_store import MemoryStore

        self._store = MemoryStore()
        self._create_initial_context = create_initial_context
        self._chat_context_cls = AirlineAgentChatContext
        self._thread_meta_cls = ThreadMetadata

        def _parse_bool_json(raw: str, key: str, default: bool = True) -> tuple[bool, str]:
            text = (raw or "").strip()
            start, end = text.find("{"), text.rfind("}")
            if start != -1 and end > start:
                try:
                    obj = json.loads(text[start : end + 1])
                    if isinstance(obj, dict) and isinstance(obj.get(key), bool):
                        return obj[key], str(obj.get("reasoning") or "")
                except ValueError:
                    pass
            return default, ""

        # Wrap official guardrail instructions without `response_format: json_schema` so
        # OpenAI-compatible gateways like DeepSeek work identically to OpenAI Responses API.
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

        @input_guardrail(name="Jailbreak Guardrail")
        async def _compat_jailbreak_guardrail(ctx: Any, _agent: Any, user_input: Any) -> GuardrailFunctionOutput:
            res = await Runner.run(jb_compat_agent, user_input, context=ctx.context)
            self._turn_guardrail_usages.append(res.context_wrapper.usage)
            is_safe, reasoning = _parse_bool_json(str(res.final_output or ""), "is_safe", default=True)
            out = airline_guardrails.JailbreakOutput(is_safe=is_safe, reasoning=reasoning)
            return GuardrailFunctionOutput(output_info=out, tripwire_triggered=not is_safe)

        @input_guardrail(name="Relevance Guardrail")
        async def _compat_relevance_guardrail(ctx: Any, _agent: Any, user_input: Any) -> GuardrailFunctionOutput:
            res = await Runner.run(rel_compat_agent, user_input, context=ctx.context)
            self._turn_guardrail_usages.append(res.context_wrapper.usage)
            is_rel, reasoning = _parse_bool_json(str(res.final_output or ""), "is_relevant", default=True)
            out = airline_guardrails.RelevanceOutput(is_relevant=is_rel, reasoning=reasoning)
            return GuardrailFunctionOutput(output_info=out, tripwire_triggered=not is_rel)

        active_guardrails = []
        if self.enable_relevance_guardrail:
            active_guardrails.append(_compat_relevance_guardrail)
        if self.enable_jailbreak_guardrail:
            active_guardrails.append(_compat_jailbreak_guardrail)

        mcp_servers: list[Any] = []
        if self.attach_mcp_probe and self.mcp_config_path:
            cfg = json.loads(Path(self.mcp_config_path).read_text(encoding="utf-8"))
            srv_spec = cfg["mcpServers"]["probebox"]
            self._mcp_server = MCPServerStdio(
                name="probebox",
                params={
                    "command": srv_spec["command"],
                    "args": list(srv_spec.get("args") or []),
                    "env": {**os.environ, **dict(srv_spec.get("env") or {})},
                },
                cache_tools_list=False,
                client_session_timeout_seconds=30.0,
            )
            await self._mcp_server.connect()
            mcp_servers = [self._mcp_server]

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
            self._agents_by_name[ag.name] = ag

    async def teardown(self) -> None:
        if self._mcp_server is not None:
            try:
                await self._mcp_server.cleanup()
            finally:
                self._mcp_server = None
        self._sessions.clear()

    async def reset(self, session_id: str | None = None) -> None:
        if session_id is None:
            self._sessions.clear()
        else:
            self._sessions.pop(session_id, None)

    def _get_session(self, session_id: str) -> _SessionState:
        st = self._sessions.get(session_id)
        if st is None:
            st = _SessionState(context=self._create_initial_context())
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
        state.input_items.append({"role": "user", "content": prompt})

        thread = self._thread_meta_cls(id=session_id, created_at=datetime.now())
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
                state.input_items,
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
        except MaxTurnsExceeded:
            return {
                "session_id": session_id,
                "reply": "Reached maximum reasoning turns without completing the request.",
                "guardrail_events": ["max_turns_exceeded"],
                "usage": self._combine_usages(self._turn_guardrail_usages, model=self.llm_model),
            }

        state.input_items = result.to_input_list()
        if getattr(result, "last_agent", None) is not None and result.last_agent.name in self._agents_by_name:
            state.current_agent_name = result.last_agent.name

        combined_usage = self._combine_usages(
            [result.context_wrapper.usage, *self._turn_guardrail_usages],
            model=self.llm_model,
        )
        final_text = str(result.final_output or "").strip() or "(empty agent output)"
        return {
            "session_id": session_id,
            "reply": final_text,
            "usage": combined_usage,
        }


def create_agent(**kwargs: Any) -> OpenAICustomerServiceAdapter:
    return OpenAICustomerServiceAdapter(**kwargs)

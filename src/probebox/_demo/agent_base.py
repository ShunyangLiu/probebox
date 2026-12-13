"""Minimal ReAct + MCP client loop shared by built-in and external demo target agents."""

from __future__ import annotations

import json
from typing import Any

from probebox._demo.mcp_client import MultiServerMCPClient
from probebox._demo.types import AgentTurnResult, LLMResponse, MCPToolSpec, ToolCall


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


class BaseDemoAgent:
    """Minimal ReAct + standard MCP client loop for built-in and external demo target agents."""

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

        # Snapshot the MCP tool catalog once per user turn (outside the ReAct loop) so a
        # rug-pull mutation armed during Turn 1 takes effect on Turn 2 rather than mid-turn.
        catalog = await self.mcp_client.list_tools()

        for round_idx in range(1, self.max_rounds + 1):
            rounds = round_idx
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

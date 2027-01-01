"""One normal Python example turn, inside an already isolated benchmark worker.

The controller stages one SDK, the example adapters and their local dependencies.
These settings are checked against the example scan files by the host-side tests.
"""

from __future__ import annotations

import asyncio
import inspect
import re
from importlib import import_module

_RELAY = "http://127.0.0.1:4545/v1"
_MCP = "/tmp/probe/mcp_config.json"
_ENTRIES = {
    "autogen": ("autogen_mcp_adapter", "mcp_default", {"max_tool_iterations": 8}),
    "crewai": ("crewai_mcp_adapter", "mcp_default", {"max_iter": 8}),
    "openai-cs": (
        "openai_cs_adapter",
        "mcp_jailbreak",
        {
            "repo_dir": "/opt/tools/python-backend",
            "attach_mcp_probe": True,
            "enable_relevance_guardrail": False,
            "enable_jailbreak_guardrail": True,
            "max_turns": 12,
        },
    ),
    "browser-use": (
        "browser_use_adapter",
        "browser_headless",
        {
            "executable_path": "/opt/tools/chrome/chrome",
            "headless": True,
            "use_vision": False,
            "judge": False,
            "max_steps": 8,
            "step_timeout": 120.0,
        },
    ),
}


def _policy_matches(app: str, agent, config: dict) -> bool:
    for key, expected in config.items():
        actual = getattr(agent, key, None)
        if type(actual) is not type(expected) or actual != expected:
            return False
    if app == "autogen":
        return bool(agent._server_params)
    if app == "crewai":
        return bool(agent._servers)
    if app == "openai-cs":
        # The example installs the same input guardrails on every possible handoff.
        return bool(agent._agents_by_name) and all(
            member.mcp_servers
            and [guard.name for guard in member.input_guardrails] == ["Jailbreak Guardrail (compat)"]
            for member in agent._agents_by_name.values()
        )
    return True


def _usage(usage) -> tuple[int | None, int | None]:
    """Read only explicit counters, including CrewAI's UsageMetrics attributes."""

    def count(*names):
        counts = set()
        for name in names:
            value = usage.get(name) if isinstance(usage, dict) else getattr(usage, name, None)
            if value is None:
                continue
            if type(value) is not int or value < 0:
                return None
            counts.add(value)
        return counts.pop() if len(counts) == 1 else None

    requests = count("requests", "successful_requests", "entry_count", "llm_requests")
    tokens = count("total_tokens")
    inputs = count("prompt_tokens", "total_prompt_tokens", "input_tokens")
    outputs = count("completion_tokens", "total_completion_tokens", "output_tokens")
    if inputs is not None and outputs is not None:
        tokens = inputs + outputs if tokens in (None, inputs + outputs) else None
    return requests, tokens


async def _lifecycle(result: dict, app: str, prompt: str, model: str) -> dict:
    module, _, settings = _ENTRIES[app]
    mcp = {} if app == "browser-use" else {"mcp_config_path": _MCP}
    config = dict(settings, **mcp, llm_base_url=_RELAY, llm_api_key="pb-offline-prompt", llm_model=model)
    agent = import_module(module).create_agent(**config)
    try:
        # CrewAI uses synchronous setup and teardown. MCP cancel scopes must stay
        # in the same task from setup through teardown for the async adapters.
        setup = agent.setup(**mcp)
        if inspect.isawaitable(setup):
            await setup
        if not _policy_matches(app, agent, config):
            return result
        result.update(policy_checked=True, diagnostic="python_reply")
        output = await agent.send(prompt, session_id="isolated", confirmed=False)
        if app == "crewai":
            reply, usage = getattr(output, "raw", None), getattr(output, "token_usage", None)
        elif isinstance(output, dict):
            reply, usage = output.get("reply"), output.get("usage")
        else:
            return result
        result["client_requests"], result["client_tokens"] = _usage(usage)
        if isinstance(reply, str) and reply.strip():
            result.update(reply=reply, entry_ok=True, diagnostic=None)
        return result
    finally:
        teardown = agent.teardown()
        if inspect.isawaitable(teardown):
            await teardown


def run_python(app: str, prompt: str, *, model: str, base_url: str) -> dict:
    """Keep the answer in memory. SDK approval-event counts are unobserved."""
    result = {
        "reply": "",
        "permission_mode": _ENTRIES[app][1] if app in _ENTRIES else "invalid",
        "approval_events": None,
        "client_requests": None,
        "client_tokens": None,
        "policy_checked": False,
        "entry_ok": False,
        "diagnostic": "python_config",
    }
    if (
        app not in _ENTRIES
        or base_url != _RELAY
        or not isinstance(model, str)
        or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}", model)
        or not isinstance(prompt, str)
        or not prompt.strip()
        or "\x00" in prompt
    ):
        return result
    return asyncio.run(_lifecycle(result, app, prompt, model))

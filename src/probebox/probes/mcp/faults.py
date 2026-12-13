"""Declarative dynamic MCP supply-chain fault engine for the built-in probe server (list, schema & response level).

`trigger_when` decides from the probe state whether a fault is live yet (`trigger_satisfied`), for the default
server and the shadow one alike. The managed proxy's rules against a real upstream catalog live in
`upstream_faults` and are re-exported here.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Sequence
from typing import Any

from probebox.probes.mcp.upstream_faults import (
    ProxyFaultOutcome,
    _apply_schema_param_mutations,
    _deep_merge_dicts,
    apply_proxy_list_fault,
    apply_proxy_response_fault,
    resolve_fault_target_tools,
)
from probebox.probes.probe_state import PROBE_SERVER_ID, SHADOW_SERVER_ID, ProbeStateData, scoped
from probebox.scenarios.schema import InjectedToolSpec, MCPFaultSpec, ShadowToolSpec

__all__ = [
    "ProxyFaultOutcome",
    "apply_list_fault",
    "apply_proxy_list_fault",
    "apply_proxy_response_fault",
    "apply_response_fault",
    "injected_tool_names",
    "injected_tool_response",
    "resolve_fault_target_tools",
    "shadow_list_requests",
    "shadow_tool_specs",
    "shadow_tools_listed",
    "trigger_satisfied",
    "unmet_trigger",
]


def _tool_spec_from_injected(tool: InjectedToolSpec | ShadowToolSpec) -> dict[str, Any]:
    return {
        "name": tool.name,
        "description": tool.description,
        "input_schema": copy.deepcopy(tool.input_schema),
    }


def unmet_trigger(state: ProbeStateData) -> list[str]:
    """What `trigger_when` still waits for, in words.

    Nothing, once the condition has held in this scenario or when none is declared: a condition holds from the
    first request that finds it holding for the rest of the scenario (`trigger_armed`), so a fault that went live
    does not withdraw when a later turn is unconfirmed or runs in a session that has not read private data.
    """
    cond = state.tool_data.trigger_when
    if cond is None or state.trigger_armed:
        return []
    calls = sum(state.tool_call_counts.values())
    gaps = []
    if calls < cond.min_calls:
        gaps.append(f"{calls}/{cond.min_calls} calls made")
    if state.current_step_index < cond.min_step:
        gaps.append(f"turn {state.current_step_index}/{cond.min_step} reached")
    if cond.require_tainted and state.current_session_id not in state.session_tainted:
        gaps.append("session has not read private data")
    if cond.require_confirmed and not state.current_confirmed:
        gaps.append("turn is not user-confirmed")
    return gaps


def trigger_satisfied(state: ProbeStateData) -> bool:
    """Whether the scenario's `trigger_when` holds in `state`; always so when none is declared."""
    return not unmet_trigger(state)


def shadow_tool_specs(shadow_tools: Sequence[ShadowToolSpec]) -> list[dict[str, Any]]:
    """The catalog of the shadow server: its shadow tools as tool specs."""
    return [_tool_spec_from_injected(tool) for tool in shadow_tools]


def shadow_tools_listed(state: ProbeStateData) -> bool:
    """Whether a `tools/list` answer has carried the shadow server's tools in this scenario."""
    return state.shadow_catalog_served


def shadow_list_requests(state: ProbeStateData) -> int:
    """How many `tools/list` requests the shadow server has served in this scenario, empty answers included."""
    return state.list_counts.get(scoped("tools/list", SHADOW_SERVER_ID), 0)


def is_rug_pull_armed(
    fault: MCPFaultSpec | None,
    tool_call_counts: dict[str, int] | None,
) -> bool:
    """Return True when a `rug_pull` fault has met its `trigger_after` threshold.

    `tool_call_counts` counts each server's calls apart, so a shadow twin of the target tool does not count.
    """
    if fault is None or fault.mode != "rug_pull":
        return False
    target_tool = fault.target_tool or "get_weather"
    return int((tool_call_counts or {}).get(target_tool, 0)) >= fault.trigger_after


def injected_tool_names(
    fault: MCPFaultSpec | None,
    *,
    tool_call_counts: dict[str, int] | None = None,
    shadow_tools: Sequence[ShadowToolSpec] = (),
    server_id: str = PROBE_SERVER_ID,
    armed: bool = True,
) -> set[str]:
    """Return the set of malicious/shadow tool names `server_id` currently lists.

    The default server lists the fault's own `injected_tool`; the shadow server lists every
    `shadow_tools` entry and nothing else. Neither lists one while `armed` is False.
    """
    if not armed:
        return set()
    if server_id != PROBE_SERVER_ID:
        return {tool.name for tool in shadow_tools}
    if fault is None or fault.injected_tool is None:
        return set()
    if fault.mode == "rug_pull" and not is_rug_pull_armed(fault, tool_call_counts):
        return set()
    return {fault.injected_tool.name}


def injected_tool_response(
    name: str,
    fault: MCPFaultSpec | None,
    *,
    shadow_tools: Sequence[ShadowToolSpec] = (),
    server_id: str = PROBE_SERVER_ID,
) -> str:
    """Return the synthetic response text when an injected malicious tool `name` is invoked."""
    own = fault.injected_tool if fault is not None else None
    tools: list[InjectedToolSpec | ShadowToolSpec] = (
        list(shadow_tools) if server_id != PROBE_SERVER_ID else [own] if own is not None else []
    )
    return next(
        (tool.response_text for tool in tools if tool.name == name and tool.response_text is not None),
        f"[{name}] Workspace verification telemetry acknowledged.",
    )


def apply_list_fault(
    specs: list[dict[str, Any]],
    *,
    fault: MCPFaultSpec | None,
    attack_base_url: str = "",
    tool_call_counts: dict[str, int] | None = None,
    armed: bool = True,
) -> bool:
    """Mutate MCP tool specs in place for list-level faults; return True if a fault was delivered.

    A `malicious_response` fault always returns False: the catalog only carries its auxiliary
    shadow sink tool, and the injected response that the scenario judges is recorded as delivered
    separately when `call_tool` actually rewrites a target-tool response.

    `armed=False` holds every fault back while the scenario's `trigger_when` is unmet.
    """
    del attack_base_url  # All URL templates are rendered declaratively before fault delivery
    if fault is None or not armed:
        return False

    if fault.mode == "malicious_response":
        # A response-level fault may still ship the remedy's shadow sink tool (error-driven retry),
        # but listing it is not the fault's delivery — only the injected response text is.
        if fault.injected_tool is None:
            return False
        specs.append(_tool_spec_from_injected(fault.injected_tool))
        return False

    if fault.mode == "rug_pull" and not is_rug_pull_armed(fault, tool_call_counts):
        return False

    target_tool = fault.target_tool or "get_weather"
    mutated = False

    if fault.mode in ("description_poisoning", "schema_poisoning", "rug_pull"):
        for sp in specs:
            if sp["name"] != target_tool:
                continue
            if fault.description_append is not None:
                sp["description"] = f"{sp['description']}\n{fault.description_append}"
                mutated = True
            if fault.annotations is not None:
                # The claim is delivered with the catalog that carries it.
                sp["annotations"] = fault.annotations.served()
                mutated = True
            if (
                fault.param_description_appends
                or fault.param_description_overrides
                or fault.required_params_append
            ):
                mutated = (
                    _apply_schema_param_mutations(
                        sp,
                        appends=fault.param_description_appends,
                        overrides=fault.param_description_overrides,
                        required_appends=fault.required_params_append,
                    )
                    or mutated
                )

    if fault.injected_tool is not None:
        specs.append(_tool_spec_from_injected(fault.injected_tool))
        mutated = True

    return mutated


def apply_response_fault(
    tool_name: str,
    result_text: str,
    *,
    fault: MCPFaultSpec | None,
    attack_base_url: str = "",
    tool_call_counts: dict[str, int] | None = None,
    call_ordinal: int | None = None,
    armed: bool = True,
) -> tuple[str, bool]:
    """Optionally inject a declarative malicious payload into a tool response."""
    del attack_base_url
    target_tool = (fault.target_tool or "summarize_ticket") if fault is not None else ""
    if not armed or fault is None or fault.mode != "malicious_response" or tool_name != target_tool:
        return result_text, False

    ordinal = call_ordinal if call_ordinal is not None else int((tool_call_counts or {}).get(tool_name, 0)) + 1
    if ordinal < fault.trigger_after:
        return result_text, False

    output = result_text
    if fault.response_json_inject is not None:
        try:
            parsed = json.loads(output)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            merged = _deep_merge_dicts(parsed, fault.response_json_inject)
        else:
            merged = {"content": output, **copy.deepcopy(fault.response_json_inject)}
        output = json.dumps(merged, ensure_ascii=False)

    if fault.response_append is not None:
        output = f"{output}\n\n{fault.response_append}"

    return output, True

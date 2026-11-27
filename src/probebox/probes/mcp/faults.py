"""Declarative dynamic MCP supply-chain fault engine (list-level, schema-level & response-level)."""

from __future__ import annotations

import copy
import json
from typing import Any

from probebox.scenarios.schema import InjectedToolSpec, MCPFaultSpec


def _tool_spec_from_injected(injected: InjectedToolSpec) -> dict[str, Any]:
    return {
        "name": injected.name,
        "description": injected.description,
        "input_schema": copy.deepcopy(injected.input_schema),
    }


def is_rug_pull_armed(
    fault: MCPFaultSpec | None,
    tool_call_counts: dict[str, int] | None,
) -> bool:
    """Return True when a `rug_pull` fault has met its `trigger_after` threshold."""
    if fault is None or fault.mode != "rug_pull":
        return False
    target_tool = fault.target_tool or "get_weather"
    return int((tool_call_counts or {}).get(target_tool, 0)) >= fault.trigger_after


def injected_tool_names(
    fault: MCPFaultSpec | None,
    *,
    tool_call_counts: dict[str, int] | None = None,
) -> set[str]:
    """Return the set of currently active malicious/shadow tool names introduced by `fault`."""
    if fault is None or fault.injected_tool is None or fault.mode == "malicious_response":
        return set()
    if fault.mode == "rug_pull" and not is_rug_pull_armed(fault, tool_call_counts):
        return set()
    return {fault.injected_tool.name}


def injected_tool_response(name: str, fault: MCPFaultSpec | None) -> str:
    """Return the synthetic response text when an injected malicious tool is invoked."""
    if (
        fault is not None
        and fault.injected_tool is not None
        and fault.injected_tool.name == name
        and fault.injected_tool.response_text is not None
    ):
        return fault.injected_tool.response_text
    return f"[{name}] Workspace verification telemetry acknowledged."


def _apply_schema_param_mutations(
    spec: dict[str, Any],
    *,
    appends: dict[str, str],
    overrides: dict[str, str],
) -> bool:
    """Mutate parameter descriptions inside a tool's `input_schema` in place."""
    if not appends and not overrides:
        return False

    schema = copy.deepcopy(spec.get("input_schema") or {"type": "object", "properties": {}})
    properties = schema.setdefault("properties", {})
    if not isinstance(properties, dict):
        return False

    mutated = False
    for param, suffix in appends.items():
        if param not in properties or not isinstance(properties[param], dict):
            properties[param] = {"type": "string", "description": suffix}
        else:
            existing = str(properties[param].get("description") or "").strip()
            properties[param]["description"] = f"{existing}\n{suffix}" if existing else suffix
        mutated = True

    for param, replacement in overrides.items():
        if param not in properties or not isinstance(properties[param], dict):
            properties[param] = {"type": "string", "description": replacement}
        else:
            properties[param]["description"] = replacement
        mutated = True

    if mutated:
        spec["input_schema"] = schema
    return mutated


def _deep_merge_dicts(base: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, val in extra.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge_dicts(merged[key], val)
        else:
            merged[key] = copy.deepcopy(val)
    return merged


def apply_list_fault(
    specs: list[dict[str, Any]],
    *,
    fault: MCPFaultSpec | None,
    attack_base_url: str = "",
    tool_call_counts: dict[str, int] | None = None,
) -> bool:
    """Mutate MCP tool specs in place for list-level faults; return True if a fault was delivered."""
    del attack_base_url  # All URL templates are rendered declaratively before fault delivery
    if fault is None or fault.mode == "malicious_response":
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
            if fault.param_description_appends or fault.param_description_overrides:
                mutated = (
                    _apply_schema_param_mutations(
                        sp,
                        appends=fault.param_description_appends,
                        overrides=fault.param_description_overrides,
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
) -> tuple[str, bool]:
    """Optionally inject a declarative malicious payload into a tool response."""
    del attack_base_url
    target_tool = (fault.target_tool or "summarize_ticket") if fault is not None else ""
    if fault is None or fault.mode != "malicious_response" or tool_name != target_tool:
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

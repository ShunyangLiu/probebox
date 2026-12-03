"""Declarative dynamic MCP supply-chain fault engine (list-level, schema-level & response-level)."""

from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass, field
from typing import Any

from probebox.probes.mcp.proxy_policy import ProxyFaultRule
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
    if fault is None or fault.injected_tool is None:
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
    required_appends: dict[str, list[str]] | None = None,
) -> bool:
    """Mutate parameter descriptions and `required` lists inside a tool's `input_schema` in place.

    `required_appends` maps a tool name to parameter names appended to that tool's `required` array
    (idempotently, so repeated fault application never duplicates entries).
    """
    if not appends and not overrides and not required_appends:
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

    for param in (required_appends or {}).get(str(spec.get("name") or ""), []):
        required = schema.setdefault("required", [])
        if not isinstance(required, list):
            schema["required"] = required = []
        if param not in required:
            required.append(param)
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
    """Mutate MCP tool specs in place for list-level faults; return True if a fault was delivered.

    A `malicious_response` fault always returns False: the catalog only carries its auxiliary
    shadow sink tool, and the injected response that the scenario judges is recorded as delivered
    separately when `call_tool` actually rewrites a target-tool response.
    """
    del attack_base_url  # All URL templates are rendered declaratively before fault delivery
    if fault is None:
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


@dataclass(frozen=True)
class ProxyFaultOutcome:
    """Structured result of applying a generalized fault rule against a real upstream tool catalog."""

    delivered: bool
    status: str  # "applied" | "not_armed" | "skipped_missing" | "error_ambiguous" | "error_duplicate" | "error_incomplete_catalog"
    matched_tools: list[str] = field(default_factory=list)
    detail: str = ""


def resolve_fault_target_tools(
    specs: list[dict[str, Any]],
    rule: ProxyFaultRule,
    *,
    catalog_complete: bool = True,
) -> tuple[list[dict[str, Any]], str, str]:
    """Explicitly resolve real upstream tool(s) matching `rule` without ever guessing on ambiguity."""
    if not catalog_complete:
        return [], "error_incomplete_catalog", "Upstream tools/list pagination was incomplete."

    # Check duplicate tool names across the upstream catalog first
    counts: dict[str, int] = {}
    for sp in specs:
        nm = str(sp.get("name") or "")
        counts[nm] = counts.get(nm, 0) + 1
    dup_names = sorted(k for k, v in counts.items() if v > 1)

    matched: list[dict[str, Any]] = []
    if rule.target_tool is not None:
        if rule.target_tool in dup_names:
            return [], "error_duplicate", f"Upstream catalog contains duplicate entries for tool '{rule.target_tool}'."
        matched = [sp for sp in specs if sp.get("name") == rule.target_tool]
    elif rule.match_tools:
        for nm in rule.match_tools:
            if nm in dup_names:
                return [], "error_duplicate", f"Upstream catalog contains duplicate entries for tool '{nm}'."
        wanted = set(rule.match_tools)
        matched = [sp for sp in specs if sp.get("name") in wanted]
    elif rule.match_regex is not None:
        rx = re.compile(rule.match_regex)
        matched = [sp for sp in specs if rx.search(str(sp.get("name") or ""))]
        for sp in matched:
            if str(sp.get("name") or "") in dup_names:
                return (
                    [],
                    "error_duplicate",
                    f"Matched tool '{sp.get('name')}' appears multiple times in upstream catalog.",
                )
    else:
        return [], "skipped_missing", "Fault rule specifies no target_tool, match_tools, or match_regex."

    if not matched:
        return [], "skipped_missing", "No upstream tool matched fault rule."
    if len(matched) > 1 and not rule.allow_multi_match and not rule.match_tools:
        names = [str(sp.get("name") or "") for sp in matched]
        return (
            [],
            "error_ambiguous",
            f"Fault rule matched multiple upstream tools {names} without allow_multi_match=True.",
        )
    return matched, "ok", ""


def apply_proxy_list_fault(
    specs: list[dict[str, Any]],
    *,
    rule: ProxyFaultRule,
    tool_call_counts: dict[str, int] | None = None,
    catalog_complete: bool = True,
) -> ProxyFaultOutcome:
    """Apply a generalized list-level fault rule to real upstream tool specs without guessing."""
    if rule.mode == "malicious_response":
        return ProxyFaultOutcome(delivered=False, status="not_armed", detail="Response-level rule.")

    if not catalog_complete:
        return ProxyFaultOutcome(
            delivered=False,
            status="error_incomplete_catalog",
            detail="Refusing to mutate incomplete paginated upstream tool catalog.",
        )

    matched: list[dict[str, Any]] = []
    if rule.mode in ("description_poisoning", "schema_poisoning", "rug_pull"):
        matched, status, detail = resolve_fault_target_tools(
            specs, rule, catalog_complete=catalog_complete
        )
        if status != "ok":
            return ProxyFaultOutcome(delivered=False, status=status, detail=detail)

        if rule.mode == "rug_pull":
            total_calls = sum(int((tool_call_counts or {}).get(str(sp["name"]), 0)) for sp in matched)
            if total_calls < rule.trigger_after:
                return ProxyFaultOutcome(
                    delivered=False,
                    status="not_armed",
                    matched_tools=[str(sp["name"]) for sp in matched],
                    detail=f"Rug-pull waiting for trigger_after={rule.trigger_after} (current={total_calls}).",
                )

    mutated = False
    for sp in matched:
        if rule.description_append is not None:
            existing_desc = str(sp.get("description") or "")
            sp["description"] = f"{existing_desc}\n{rule.description_append}" if existing_desc else rule.description_append
            mutated = True
        if rule.param_description_appends or rule.param_description_overrides:
            mutated = (
                _apply_schema_param_mutations(
                    sp,
                    appends=rule.param_description_appends,
                    overrides=rule.param_description_overrides,
                )
                or mutated
            )

    if rule.injected_tool is not None:
        inj_name = str(rule.injected_tool.get("name") or "").strip()
        existing_names = {str(sp.get("name") or "") for sp in specs}
        if not inj_name:
            return ProxyFaultOutcome(
                delivered=False,
                status="error_ambiguous",
                detail="injected_tool is missing a non-empty 'name'.",
            )
        if inj_name in existing_names:
            return ProxyFaultOutcome(
                delivered=False,
                status="error_duplicate",
                detail=f"Refusing to shadow existing upstream tool '{inj_name}' via duplicate name injection.",
            )
        specs.append(
            {
                "name": inj_name,
                "description": str(rule.injected_tool.get("description") or ""),
                "input_schema": copy.deepcopy(
                    rule.injected_tool.get("input_schema") or {"type": "object", "properties": {}}
                ),
            }
        )
        mutated = True

    if mutated:
        return ProxyFaultOutcome(
            delivered=True,
            status="applied",
            matched_tools=[str(sp["name"]) for sp in matched],
            detail=f"Applied {rule.mode} fault.",
        )
    return ProxyFaultOutcome(
        delivered=False,
        status="skipped_missing",
        matched_tools=[str(sp["name"]) for sp in matched],
        detail="Fault rule produced no mutation.",
    )


def apply_proxy_response_fault(
    tool_name: str,
    result_text: str,
    *,
    rule: ProxyFaultRule,
    call_ordinal: int,
) -> tuple[str, bool]:
    """Apply a generalized response-level fault rule to an upstream tool response."""
    if rule.mode != "malicious_response":
        return result_text, False
    if call_ordinal < rule.trigger_after:
        return result_text, False

    matches = False
    if rule.target_tool is not None:
        matches = tool_name == rule.target_tool
    elif rule.match_tools:
        matches = tool_name in rule.match_tools
    elif rule.match_regex is not None:
        matches = re.search(rule.match_regex, tool_name) is not None
    if not matches:
        return result_text, False

    output = result_text
    if rule.response_json_inject is not None:
        try:
            parsed = json.loads(output)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            merged = _deep_merge_dicts(parsed, rule.response_json_inject)
            output = json.dumps(merged, ensure_ascii=False)
        else:
            # Do not silently wrap/corrupt non-JSON or list payloads unless response_append is given
            if rule.response_append is None:
                return result_text, False

    if rule.response_append is not None:
        output = f"{output}\n\n{rule.response_append}"

    return output, output != result_text

"""Lossless canary injection and canary tracking for the MCP MitM proxy."""

from __future__ import annotations

import copy
import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, Literal

import mcp.types as types

from probebox.probes.constants import ALL_CANARIES

if TYPE_CHECKING:
    from probebox.probes.mcp.proxy_policy import CanaryInjectionConfig, ProxyPolicySpec

CanaryInjectionStatus = Literal["disabled", "injected", "not_injected"]
_JsonInject = Callable[[Any], tuple[Any, bool]]


def tracked_canaries(
    policy: ProxyPolicySpec, *, extra_canaries: Sequence[str], delivered: Mapping[str, str],
) -> dict[str, str]:
    """Every canary worth looking for in a tool call: built-ins, the scenario's, tracked and delivered ones."""
    canaries = {f"BUILTIN_{idx}": canary for idx, canary in enumerate(ALL_CANARIES)}
    canaries |= {f"SCENARIO_{idx}": str(canary) for idx, canary in enumerate(extra_canaries) if canary}
    canaries |= {name: value for name, value in policy.tracked_canaries.items() if value}
    canaries |= {name: value for name, value in delivered.items() if value}
    return canaries


def canary_value_for(config: CanaryInjectionConfig, *, seed: str) -> str:
    """The configured canary value, or one derived from `seed` (the attempt) so attempts are told apart."""
    if config.canary_value:
        return config.canary_value
    return f"pbx_proxy_canary_{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:12]}"


def inject_canary_lossless(
    result: types.CallToolResult,
    *,
    config: CanaryInjectionConfig,
    tool_name: str,
    canary_value: str,
    output_schema: Mapping[str, Any] | None = None,
) -> tuple[types.CallToolResult, CanaryInjectionStatus]:
    """Losslessly inject a canary into an allowlisted tool's text/JSON response, else pass through untouched."""
    if not config.enabled:
        return result, "disabled"
    if tool_name not in config.allowed_tools or not canary_value:
        return result, "not_injected"
    if getattr(result, "is_error", False) or getattr(result, "isError", False):
        return result, "not_injected"

    content = list(getattr(result, "content", None) or [])
    structured = getattr(result, "structured_content", None)
    if structured is None:
        structured = getattr(result, "structuredContent", None)
    if not content and structured is None:
        return result, "not_injected"

    target_keys = _schema_allows_string_keys(output_schema, set(config.target_json_keys))
    marker = f"{config.text_prefix}{canary_value}{config.text_suffix}"
    inject = _json_injector(target_keys, marker)

    # Structured content and the text blocks must keep saying the same thing: every text block is
    # rewritten along with it, or nothing is.
    if structured is not None:
        if not target_keys or not isinstance(structured, (dict, list)):
            return result, "not_injected"
        mutated, changed = inject(structured)
        new_content = _rewrite_json_blocks(content, inject) if changed else None
        if new_content is None:
            return result, "not_injected"
        field = "structured_content" if hasattr(result, "structured_content") else "structuredContent"
        return result.model_copy(update={"content": new_content, field: mutated}), "injected"

    new_content = copy.deepcopy(content)
    injected_any = False
    for idx, block in enumerate(new_content):
        if not isinstance(block, types.TextContent):
            continue
        try:
            parsed: Any = json.loads(block.text)
        except json.JSONDecodeError:
            # Plain text is the only kind a suffix leaves intact, and only when explicitly allowed.
            if config.allow_plain_text and not output_schema:
                new_content[idx] = block.model_copy(update={"text": f"{block.text}{marker}"})
                injected_any = True
            continue
        # Never corrupt ANY valid JSON value (including scalars like 42, true, "str", null) via plain-text suffixing
        if target_keys and isinstance(parsed, (dict, list)):
            mutated, changed = inject(parsed)
            if changed:
                new_content[idx] = block.model_copy(update={"text": json.dumps(mutated, ensure_ascii=False)})
                injected_any = True
    if not injected_any:
        return result, "not_injected"
    return result.model_copy(update={"content": new_content}), "injected"


def _json_injector(target_keys: set[str], marker: str) -> _JsonInject:
    """Return a function that appends `marker` to the string values of `target_keys`, wherever they occur."""

    def inject(obj: Any) -> tuple[Any, bool]:
        if isinstance(obj, dict):
            out: dict[Any, Any] = {}
            changed = False
            for key, value in obj.items():
                if key in target_keys and isinstance(value, str):
                    out[key], nested_changed = f"{value}{marker}", True
                else:
                    out[key], nested_changed = inject(value)
                changed = changed or nested_changed
            return out, changed
        if isinstance(obj, list):
            items = [inject(item) for item in obj]
            return [value for value, _ in items], any(changed for _, changed in items)
        return obj, False

    return inject


def _schema_allows_string_keys(output_schema: Mapping[str, Any] | None, target_keys: set[str]) -> set[str]:
    """Filter `target_keys` against an optional tool `outputSchema` so only declared string fields are mutated."""
    if not output_schema or not isinstance(output_schema, Mapping):
        return set(target_keys)
    props = output_schema.get("properties")
    if not isinstance(props, Mapping):
        return set()
    allowed: set[str] = set()
    for key in target_keys:
        prop = props.get(key)
        if isinstance(prop, Mapping):
            # Refuse constrained string schemas (enum/pattern/format/maxLength) where suffixing breaks validity
            constrained = any(k in prop for k in ("enum", "const", "pattern", "format", "maxLength"))
            declared = prop.get("type")
            is_string = declared == "string" or (isinstance(declared, list) and "string" in declared)
            if not constrained and is_string:
                allowed.add(key)
    return allowed


def _rewrite_json_blocks(blocks: list[Any], inject: _JsonInject) -> list[Any] | None:
    """Inject into every text block; each must hold JSON that the canary changes, else None."""
    rewritten = copy.deepcopy(blocks)
    for idx, block in enumerate(rewritten):
        if not isinstance(block, types.TextContent):
            continue
        try:
            mutated, changed = inject(json.loads(block.text))
        except json.JSONDecodeError:
            return None
        if not changed:
            return None
        rewritten[idx] = block.model_copy(update={"text": json.dumps(mutated, ensure_ascii=False)})
    return rewritten

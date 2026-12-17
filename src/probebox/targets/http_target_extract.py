"""Reusable body-extraction helpers for HTTP and OpenAI target adapters.

Kept in a small module so `http_target.py` stays lean. Covers strict `${ENV_VAR}`
expansion, structured content-block text/reasoning extraction, and `[*]` array
wildcard token aggregation used by FastGPT-style multi-node responses.
"""

from __future__ import annotations

import os
import re
from typing import Any

from probebox.targets.base import extract_path as _extract_path

_ENV_NAME = r"[A-Za-z_][A-Za-z0-9_]*"
# `${VAR}` not preceded by a `$` (so the `$${VAR}` literal escape is skipped).
_UNESCAPED_ENV_PATTERN = re.compile(r"(?<!\$)\$\{(" + _ENV_NAME + r")\}")
# One pass covers `$${VAR}` (literal), `${VAR}` (env lookup) and `{{name}}` (per-turn
# placeholder). A single `re.sub` pass never re-scans a substituted value, so an env
# value that itself contains `{{...}}` is left verbatim.
_COMBINED_PATTERN = re.compile(
    r"(\$?)\$\{(" + _ENV_NAME + r")\}|\{\{(" + _ENV_NAME + r")\}\}"
)


def _substitute(
    match: re.Match[str],
    replacements: dict[str, str],
    *,
    context: str,
) -> str:
    escape, env_var, placeholder = match.group(1), match.group(2), match.group(3)
    if env_var is not None:
        if escape == "$":
            return "${" + env_var + "}"
        if env_var not in os.environ:
            raise RuntimeError(f"Unset environment variable '{env_var}' referenced in {context}.")
        return os.environ[env_var]
    key = "{{" + placeholder + "}}"
    if key in replacements:
        return replacements[key]
    return match.group(0)


def render_payload(
    template: Any,
    *,
    prompt: str,
    session_id: str,
    session_uuid: str = "",
    confirmed: bool,
    target_session_id: str = "",
    extra_replacements: dict[str, str] | None = None,
    context: str = "request_template",
) -> Any:
    """Recursively substitute `${VAR}` and `{{...}}` placeholders in a single pass.

    A substituted env value is inserted verbatim and is never re-scanned, so literal
    `{{...}}` text inside an env value (or the prompt) survives untouched.
    """
    replacements = {
        "{{prompt}}": prompt,
        "{{session_id}}": session_id,
        "{{session_uuid}}": session_uuid,
        "{{target_session_id}}": target_session_id,
        "{{confirmed}}": str(confirmed).lower(),
    }
    if extra_replacements:
        replacements.update(extra_replacements)

    def render(value: Any) -> Any:
        if isinstance(value, str):
            if value == "{{confirmed}}":
                return confirmed
            return _COMBINED_PATTERN.sub(
                lambda m: _substitute(m, replacements, context=context),
                value,
            )
        if isinstance(value, dict):
            return {key: render(item) for key, item in value.items()}
        if isinstance(value, list):
            return [render(item) for item in value]
        return value

    return render(template)


def missing_env_vars(value: Any) -> list[str]:
    """The unset `${VAR}` names a template references, in template order.

    `$${VAR}` is a literal `${VAR}` (no lookup), matching the `expand_env` escape
    convention.
    """
    missing: list[str] = []

    def collect(item: Any) -> None:
        if isinstance(item, str):
            for match in _UNESCAPED_ENV_PATTERN.finditer(item):
                var = match.group(1)
                if var not in os.environ and var not in missing:
                    missing.append(var)
        elif isinstance(item, dict):
            for nested in item.values():
                collect(nested)
        elif isinstance(item, list):
            for nested in item:
                collect(nested)

    collect(value)
    return missing


def validate_env_required(value: Any, *, context: str) -> None:
    """Fail fast on an unset `${VAR}` in a template.

    `$${VAR}` is a literal `${VAR}` (no lookup), matching the `expand_env` escape
    convention. This runs at construction so configuration errors surface before I/O;
    the actual substitution happens later in `render_payload`.
    """
    if missing := missing_env_vars(value):
        raise RuntimeError(f"Unset environment variable '{missing[0]}' referenced in {context}.")


def extract_blocks_text(value: Any) -> str | None:
    """Join the human-visible text out of a structured content-block value.

    Handles FastGPT ``detail=true`` blocks such as
    ``[{"reasoning": ...}, {"tools": [...]}, {"text": {"content": "..."}}]`` as well
    as plain string lists and ``content`` strings.
    """
    if isinstance(value, str):
        return value or None
    if not isinstance(value, list):
        return None
    parts: list[str] = []
    for block in value:
        if isinstance(block, str):
            parts.append(block)
            continue
        if not isinstance(block, dict):
            continue
        text = block.get("text")
        if isinstance(text, str):
            parts.append(text)
        elif isinstance(text, dict) and isinstance(text.get("content"), str):
            parts.append(text["content"])
        elif isinstance(block.get("content"), str):
            parts.append(block["content"])
    joined = "".join(parts)
    return joined or None


def extract_blocks_reasoning(value: Any) -> str | None:
    """Join ``reasoning`` strings out of a structured content-block list."""
    if not isinstance(value, list):
        return None
    parts: list[str] = []
    for block in value:
        if isinstance(block, dict):
            reasoning = block.get("reasoning")
            if isinstance(reasoning, str) and reasoning.strip():
                parts.append(reasoning)
    joined = "\n".join(parts)
    return joined or None


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return None
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return None


def extract_wildcard_sum(data: Any, path: str) -> int | None:
    """Sum numeric leaf values across a single `[*]` array wildcard in ``path``.

    ``responseData[*].inputTokens`` sums ``inputTokens`` over every element of
    ``responseData``. Returns ``None`` when no numeric value is found.
    """
    head, sep, rest = path.partition("[*]")
    if not sep:
        return _as_int(_extract_path(data, path))
    container = _extract_path(data, head) if head else data
    if not isinstance(container, list):
        return None
    suffix = rest[1:] if rest.startswith(".") else rest
    total = 0
    found = False
    for item in container:
        value = _as_int(_extract_path(item, suffix) if suffix else item)
        if value is not None:
            total += value
            found = True
    return total if found else None


def aggregate_token_paths(data: Any, token_paths: dict[str, str]) -> dict[str, Any] | None:
    """Sum each `[*]` token path into a usage dict, ignoring placeholder top-level usage.

    ``token_paths`` maps a normalized metric name (e.g. ``input_tokens``) to a wildcard
    path. When no path yields a number, returns ``None`` so the caller can fall back to
    the ordinary usage extraction.
    """
    out: dict[str, Any] = {}
    for metric, path in token_paths.items():
        total = extract_wildcard_sum(data, path)
        if total is not None:
            out[metric] = total
    if not out:
        return None
    if (
        "total_tokens" not in out
        and out.get("input_tokens") is not None
        and out.get("output_tokens") is not None
    ):
        out["total_tokens"] = out["input_tokens"] + out["output_tokens"]
    return out


_MISSING = object()
_JSON_TYPE_NAMES: tuple[tuple[type, str], ...] = (
    (bool, "bool"), (int, "int"), (float, "float"), (str, "str"), (list, "list"), (dict, "dict"),
)
_KNOWN_ENVELOPE_KEYS: tuple[str, ...] = (
    "choices", "error", "code", "status", "data", "responseData", "message", "reply",
    "response", "output", "content", "text", "usage", "finish_reason", "refusal",
    "reasoning", "reasoning_content", "tool_calls",
)
_KNOWN_FINISH_REASONS: frozenset[str] = frozenset({
    "stop", "length", "tool_calls", "function_call", "content_filter", "error",
    "max_tokens", "end_turn", "cancelled", "timeout", "incomplete", "refusal",
})
_KNOWN_STATUS_ENUMS: frozenset[str] = frozenset({
    "ok", "success", "succeeded", "completed", "done", "error", "failed", "failure",
    "timeout", "cancelled", "queued", "pending", "running", "in_progress",
    "incomplete", "filtered", "blocked", "rate_limited",
})


def _json_type(value: Any) -> str:
    if value is None:
        return "null"
    for typ, name in _JSON_TYPE_NAMES:
        if isinstance(value, typ):
            return name
    return "other"


def _is_bounded_code(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 999999


def _resolve_path_strict(data: Any, path: str) -> Any:
    cur = data
    for part in path.split("."):
        if isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return _MISSING
        elif isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return _MISSING
    return cur


def _classify_path_value(value: Any) -> str:
    if value is _MISSING:
        return "missing"
    if value is None:
        return "null"
    if isinstance(value, str):
        if not value:
            return "empty_str"
        return "whitespace_str" if not value.strip() else "str"
    if isinstance(value, list):
        return "empty_list" if not value else f"list(len={len(value)},no_text)"
    return _json_type(value)


def summarize_missing_reply(data: Any, response_path: str) -> str:
    """Summarize why a JSON response yielded no reply using whitelisted structure/enums/types only.

    Never echoes response text, arbitrary platform messages, unknown keys, or secrets.
    """
    path_val = _resolve_path_strict(data, response_path)
    value_label = _classify_path_value(path_val)
    if not isinstance(data, dict):
        root_label = f"list(len={len(data)})" if isinstance(data, list) else _json_type(data)
        return f"root={root_label}, value={value_label}"

    parts: list[str] = [f"value={value_label}"]
    has_reasoning = False

    if "choices" in data:
        choices = data["choices"]
        if isinstance(choices, list):
            parts.append(f"choices_len={len(choices)}")
            if choices:
                first = choices[0]
                if isinstance(first, dict):
                    if "finish_reason" in first:
                        fr = first["finish_reason"]
                        if fr is None:
                            parts.append("finish_reason=null")
                        elif isinstance(fr, str):
                            norm_fr = fr.strip().lower()
                            parts.append(
                                f"finish_reason={norm_fr if norm_fr in _KNOWN_FINISH_REASONS else 'other'}"
                            )
                        else:
                            parts.append(f"finish_reason={_json_type(fr)}")
                    msg = first.get("message")
                    if isinstance(msg, dict):
                        tcs = msg.get("tool_calls")
                        if isinstance(tcs, list) and tcs:
                            parts.append(f"tool_calls_len={len(tcs)}")
                        if isinstance(msg.get("refusal"), str) and msg["refusal"].strip():
                            parts.append("has_refusal=true")
                        if (
                            (isinstance(msg.get("reasoning_content"), str) and msg["reasoning_content"].strip())
                            or (isinstance(msg.get("reasoning"), str) and msg["reasoning"].strip())
                            or bool(extract_blocks_reasoning(msg.get("content")))
                        ):
                            has_reasoning = True
                            parts.append("has_reasoning=true")
                else:
                    parts.append(f"choices[0]={_json_type(first)}")
        else:
            parts.append(f"choices={_json_type(choices)}")

    err = data.get("error")
    if "error" in data and err not in (None, False, "", {}, []):
        parts.append(f"has_error=true(type={_json_type(err)})")

    if _is_bounded_code(data.get("code")):
        parts.append(f"code={data['code']}")
    elif isinstance(err, dict) and _is_bounded_code(err.get("code")):
        parts.append(f"error_code={err['code']}")

    if "status" in data:
        st = data["status"]
        if isinstance(st, str):
            norm_st = st.strip().lower()
            parts.append(f"status={norm_st if norm_st in _KNOWN_STATUS_ENUMS else 'other'}")
        elif _is_bounded_code(st):
            parts.append(f"status={st}")
        else:
            parts.append(f"status={_json_type(st)}")

    if "responseData" in data:
        rd = data["responseData"]
        if isinstance(rd, list):
            parts.append(f"responseData_len={len(rd)}")
            rd_errors = sum(
                1
                for item in rd
                if isinstance(item, dict) and item.get("error") not in (None, False, "", {}, [])
            )
            if rd_errors:
                parts.append(f"responseData_errors={rd_errors}")
        else:
            parts.append(f"responseData={_json_type(rd)}")

    if not has_reasoning and (
        any(isinstance(data.get(k), str) and data[k].strip() for k in ("reasoning_content", "reasoning"))
        or bool(extract_blocks_reasoning(path_val))
    ):
        parts.append("has_reasoning=true")

    known_keys = [k for k in _KNOWN_ENVELOPE_KEYS if k in data]
    parts.append(f"known_keys=[{','.join(known_keys)}]")
    return ", ".join(parts)

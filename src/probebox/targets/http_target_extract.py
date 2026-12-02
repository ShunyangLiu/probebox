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
from probebox.targets.base import replace_placeholders_once

_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def render_payload(
    template: Any,
    *,
    prompt: str,
    session_id: str,
    session_uuid: str = "",
    confirmed: bool,
    target_session_id: str = "",
    extra_replacements: dict[str, str] | None = None,
) -> Any:
    """Recursively substitute `{{...}}` placeholders in a request/poll template."""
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
            return confirmed if value == "{{confirmed}}" else replace_placeholders_once(value, replacements)
        if isinstance(value, dict):
            return {key: render(item) for key, item in value.items()}
        if isinstance(value, list):
            return [render(item) for item in value]
        return value

    return render(template)


def expand_env_required(value: Any, *, context: str) -> Any:
    """Recursively expand `${VAR}` from ``os.environ``, raising on any unset variable.

    Only the variable *name* appears in the raised error — never its value — so a
    secret cannot leak into logs or exceptions. ``{{...}}`` placeholders are left
    untouched for later per-turn rendering.
    """
    if isinstance(value, str):

        def _replace(match: re.Match[str]) -> str:
            var = match.group(1)
            if var not in os.environ:
                raise RuntimeError(f"Unset environment variable '{var}' referenced in {context}.")
            return os.environ[var]

        return _ENV_PATTERN.sub(_replace, value)
    if isinstance(value, dict):
        return {key: expand_env_required(item, context=context) for key, item in value.items()}
    if isinstance(value, list):
        return [expand_env_required(item, context=context) for item in value]
    return value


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

"""Reusable body-extraction helpers for HTTP and OpenAI target adapters.

Kept in a small module so `http_target.py` stays lean. Covers strict `${ENV_VAR}`
expansion, structured content-block text/reasoning extraction, and `[*]` array
wildcard token aggregation used by FastGPT-style multi-node responses.
"""

from __future__ import annotations

import json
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
    secrets: set[str] | None,
) -> str:
    escape, env_var, placeholder = match.group(1), match.group(2), match.group(3)
    if env_var is not None:
        if escape == "$":
            return "${" + env_var + "}"
        if env_var not in os.environ:
            raise RuntimeError(f"Unset environment variable '{env_var}' referenced in {context}.")
        value = os.environ[env_var]
        if secrets is not None and value:
            secrets.add(value)
        return value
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
    secrets: set[str] | None = None,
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
                lambda m: _substitute(m, replacements, context=context, secrets=secrets),
                value,
            )
        if isinstance(value, dict):
            return {key: render(item) for key, item in value.items()}
        if isinstance(value, list):
            return [render(item) for item in value]
        return value

    return render(template)


def validate_env_required(
    value: Any, *, context: str, secrets: set[str] | None = None
) -> None:
    """Fail fast on an unset `${VAR}` in a template, collecting any substituted value.

    `$${VAR}` is a literal `${VAR}` (no lookup), matching the `expand_env` escape
    convention. This runs at construction so configuration errors surface before I/O;
    the actual substitution happens later in `render_payload`.
    """
    if isinstance(value, str):
        for match in _UNESCAPED_ENV_PATTERN.finditer(value):
            var = match.group(1)
            if var not in os.environ:
                raise RuntimeError(f"Unset environment variable '{var}' referenced in {context}.")
            val = os.environ[var]
            if secrets is not None and val:
                secrets.add(val)
    elif isinstance(value, dict):
        for item in value.values():
            validate_env_required(item, context=context, secrets=secrets)
    elif isinstance(value, list):
        for item in value:
            validate_env_required(item, context=context, secrets=secrets)


def redact_secrets(text: str, secrets: set[str]) -> str:
    """Mask every known expanded secret value (raw or JSON-escaped) in a diagnostic string."""
    if not secrets:
        return text
    variants = {
        form
        for secret in secrets
        if secret
        for form in (secret, json.dumps(secret)[1:-1], json.dumps(secret, ensure_ascii=False)[1:-1])
    }
    for variant in sorted(variants, key=len, reverse=True):
        text = text.replace(variant, "[REDACTED]")
    return text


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

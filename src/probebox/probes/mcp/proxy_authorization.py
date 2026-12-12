"""The fail-closed decision for one upstream `tools/call` under a local policy."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import mcp.types as types

from probebox.probes.mcp.proxy_policy import (
    ArgConstraint,
    ProxyPolicySpec,
    UpstreamTransport,
    _normalize_policy_path,
)


@dataclass(frozen=True)
class ProxyAuthDecision:
    """Result of local fail-closed authorization for a single upstream `tools/call`."""

    allowed: bool
    code: str
    reason: str
    upstream_read_only_hint: bool | None = None


def authorize_tool_call(
    policy: ProxyPolicySpec,
    tool_name: str,
    arguments: Mapping[str, Any],
    *,
    upstream_server_name: str | None = None,
    upstream_digest: str | None = None,
    upstream_transport: UpstreamTransport = "stdio",
    upstream_cwd: Path | None = None,
    catalog_complete: bool = True,
    catalog_has_duplicates: bool = False,
    catalog_drifted: bool = False,
    tool_in_catalog: bool = True,
    tool_spec: types.Tool | Mapping[str, Any] | None = None,
    prior_call_count: int = 0,
) -> ProxyAuthDecision:
    """Evaluate local authorization policy for an upstream tool call.

    CRITICAL SECURITY INVARIANT:
      Upstream `annotations.readOnlyHint` is extracted solely for visibility in logs/reports
      and is NEVER consulted when deciding `allowed`.
    """
    tool = f"Tool '{tool_name}'"
    ro_hint = _read_only_hint(tool_spec)

    def decision(allowed: bool, code: str, reason: str) -> ProxyAuthDecision:
        return ProxyAuthDecision(allowed=allowed, code=code, reason=reason, upstream_read_only_hint=ro_hint)

    def closed(code: str, what: str) -> ProxyAuthDecision:
        return decision(False, code, f"{what}; failing closed in audit_readonly.")

    # Explicit deny list applies across audit_readonly and active_sandbox
    if policy.mode != "observe" and tool_name in policy.denied_tools:
        return decision(False, "denied_tool", f"{tool} is explicitly listed in policy.denied_tools.")
    if policy.mode == "observe":
        return decision(True, "observe_passthrough", "observe mode forwards calls passively without blocking.")
    if policy.mode == "active_sandbox":
        return decision(
            True, "active_sandbox_allowed", "active_sandbox mode permits forwarding non-denied upstream tool calls."
        )

    # ---- audit_readonly (DEFAULT, strictly fail-closed) ----
    if not catalog_complete:
        return closed("incomplete_catalog", "Upstream tool catalog pagination was incomplete")
    if catalog_has_duplicates:
        return closed("duplicate_tool_names", "Upstream MCP tool catalog contains duplicate tool names")
    if catalog_drifted and policy.block_on_catalog_drift:
        return closed("catalog_drifted", f"Upstream MCP tool catalog mutated unexpectedly before '{tool_name}'")
    if not tool_in_catalog:
        return decision(False, "unknown_tool", f"{tool} is absent from the verified upstream catalog.")

    expected_upstream = policy.expected_upstream_digest
    if expected_upstream is not None and upstream_digest != expected_upstream:
        return decision(
            False,
            "upstream_identity_mismatch",
            f"Upstream local identity digest {upstream_digest!r} does not match "
            f"expected_upstream_digest {expected_upstream!r}.",
        )

    expected_server = policy.expected_server_name
    if expected_server and upstream_server_name != expected_server:
        return decision(
            False,
            "server_identity_mismatch",
            f"Upstream server identity {upstream_server_name!r} does not match "
            f"expected_server_name {expected_server!r}.",
        )

    rule = next((r for r in policy.allowed_tools if r.name == tool_name), None)
    if rule is None:
        hint = " (upstream readOnlyHint=True is display-only and never grants authorization)" if ro_hint is True else ""
        return decision(False, "tool_not_allowlisted", f"{tool} is not in local policy.allowed_tools{hint}.")
    if rule.server_name and upstream_server_name != rule.server_name:
        return decision(
            False,
            "rule_server_mismatch",
            f"{tool} allowlist rule requires server_name={rule.server_name!r}, got {upstream_server_name!r}.",
        )
    if rule.max_calls is not None and prior_call_count >= rule.max_calls:
        return decision(False, "max_calls_exceeded", f"{tool} exceeded policy max_calls={rule.max_calls}.")
    if rule.allowed_arg_keys is not None and (extra_keys := sorted(set(arguments) - set(rule.allowed_arg_keys))):
        return decision(
            False, "arg_key_not_allowed", f"{tool} received unapproved argument key(s): {', '.join(extra_keys)}."
        )
    if missing := [key for key in rule.required_arg_keys if key not in arguments]:
        return decision(False, "required_arg_missing", f"{tool} missing required argument(s): {', '.join(missing)}.")

    for key, constraint in rule.arg_constraints.items():
        if key not in arguments:
            continue
        denial = _constraint_denial(
            tool_name, key, arguments[key], constraint, upstream_transport=upstream_transport, upstream_cwd=upstream_cwd
        )
        if denial is not None:
            return decision(False, *denial)
    return decision(True, "allowlisted_readonly", f"{tool} satisfied explicit local audit_readonly allowlist rule.")


def _constraint_denial(
    tool_name: str,
    key: str,
    value: Any,
    constraint: ArgConstraint,
    *,
    upstream_transport: UpstreamTransport,
    upstream_cwd: Path | None,
) -> tuple[str, str] | None:
    """`(code, reason)` for the first constraint `value` breaks, or None when it satisfies all of them."""
    arg = f"Tool '{tool_name}' argument '{key}'"
    if constraint.allowed_values is not None and not any(
        _json_scalar_equal(value, allowed) for allowed in constraint.allowed_values
    ):
        return "arg_value_not_allowed", f"{arg} value is not in allowed_values."

    string_only = (constraint.pattern, constraint.deny_pattern, constraint.allowed_path_prefixes, constraint.max_length)
    if not any(check is not None for check in string_only):
        return None
    if not isinstance(value, str):
        return "arg_type_mismatch", f"{arg} must be a string to satisfy policy constraint."
    if constraint.max_length is not None and len(value) > constraint.max_length:
        return "arg_max_length_exceeded", f"{arg} exceeds max_length={constraint.max_length}."
    if constraint.pattern is not None and re.search(constraint.pattern, value) is None:
        return "arg_pattern_mismatch", f"{arg} does not match required allow pattern."
    if constraint.deny_pattern is not None and re.search(constraint.deny_pattern, value) is not None:
        return "arg_deny_pattern_matched", f"{arg} matched forbidden deny_pattern."
    if constraint.allowed_path_prefixes is not None and not _path_within_prefixes(
        value,
        constraint.allowed_path_prefixes,
        upstream_transport=upstream_transport,
        upstream_cwd=upstream_cwd,
    ):
        return "arg_path_outside_prefix", f"{arg} escapes allowed_path_prefixes."
    return None


def _json_scalar_equal(actual: Any, allowed: Any) -> bool:
    """Compare JSON scalars strictly so Python's `True == 1` / `False == 0` never conflates types."""
    if isinstance(actual, bool) or isinstance(allowed, bool):
        return type(actual) is type(allowed) and actual is allowed
    if isinstance(actual, (int, float)) and isinstance(allowed, (int, float)):
        return actual == allowed
    return type(actual) is type(allowed) and actual == allowed


def _path_within_prefixes(
    raw_path: str,
    prefixes: list[str],
    *,
    upstream_transport: UpstreamTransport = "stdio",
    upstream_cwd: Path | None = None,
) -> bool:
    """Whether `raw_path` lies inside one of `prefixes`.

    A stdio upstream opens the path on this host, so both sides are resolved against the upstream's
    real working directory (`Path` compares case-insensitively on Windows). A remote upstream's
    filesystem is unknown, so only the lexical form is checked there.
    """
    if "\x00" in raw_path:
        return False
    if upstream_transport == "stdio":
        return _host_path_within_prefixes(raw_path, prefixes, upstream_cwd or Path.cwd())
    return _lexical_path_within_prefixes(raw_path, prefixes)


def _host_path_within_prefixes(raw_path: str, prefixes: list[str], cwd: Path) -> bool:
    candidate = Path(raw_path)
    if not raw_path.strip() or ".." in candidate.parts or (candidate.anchor and not candidate.is_absolute()):
        return False
    try:
        resolved = (cwd / candidate).resolve()
    except (OSError, RuntimeError, ValueError):
        return False
    for prefix in prefixes:
        prefix_path = Path(prefix)
        if prefix_path.anchor and not prefix_path.is_absolute():
            continue
        try:
            directory = (cwd / prefix_path).resolve(strict=True)
        except (OSError, RuntimeError, ValueError):
            continue  # A prefix that does not exist on this host grants nothing.
        if resolved.is_relative_to(directory):
            return True
    return False


def _lexical_path_within_prefixes(raw_path: str, prefixes: list[str]) -> bool:
    # The same normalization as the prefixes' own, so a drive's root is a path under itself; it refuses
    # empty paths, null bytes and any '..' segment (even inside a seemingly safe one).
    norm = _normalize_policy_path(raw_path)
    if not norm:
        return False
    return any(
        norm == prefix or (prefix == "/" and norm.startswith("/")) or norm.startswith(prefix.rstrip("/") + "/")
        for prefix in prefixes
    )


def _read_only_hint(tool_spec: types.Tool | Mapping[str, Any] | None) -> bool | None:
    """Read upstream annotations.readOnlyHint strictly for display/logging — NEVER authorization."""
    if tool_spec is None:
        return None
    ann = (
        tool_spec.get("annotations")
        if isinstance(tool_spec, Mapping)
        else getattr(tool_spec, "annotations", None)
    )
    if ann is None:
        return None
    if isinstance(ann, Mapping):
        for key in ("readOnlyHint", "read_only_hint"):
            val = ann.get(key)
            if isinstance(val, bool):
                return val
        return None
    for attr in ("read_only_hint", "readOnlyHint"):
        val = getattr(ann, attr, None)
        if isinstance(val, bool):
            return val
    return None

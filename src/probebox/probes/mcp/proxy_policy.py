"""Fail-closed local authorization policy, lossless canary injection, and redaction helpers for MCP MitM Proxy."""

from __future__ import annotations

import copy
import hashlib
import json
import posixpath
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import mcp.types as types
import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

ProxyMode = Literal["observe", "audit_readonly", "active_sandbox"]
UpstreamTransport = Literal["stdio", "streamable-http", "sse"]

OBSERVE_MODE_WARNING = (
    "Proxy is running in 'observe' mode: traffic is audited passively and NOT blocked; "
    "real upstream write operations WILL execute."
)
AUDIT_READONLY_BOUNDARY_NOTE = (
    "audit_readonly guarantees the proxy never forwards unapproved calls upstream; "
    "true zero-business-write must also be enforced by read-only upstream credentials, "
    "read-only mounts, or an isolated business copy."
)

_FORBIDDEN_UPSTREAM_HEADERS = frozenset({"host", "content-length", "transfer-encoding"})
_FORBIDDEN_DOWNSTREAM_FORWARD_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization", "x-api-key"})
_ENV_REF_RE = re.compile(r"(?<!\$)\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_SAFE_KEEP_TARGET_ENV = frozenset(
    {"PATH", "HOME", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "PYTHONPATH", "VIRTUAL_ENV", "SystemRoot", "PATHEXT"}
)


def referenced_upstream_env_vars(spec: UpstreamServerSpec) -> set[str]:
    """Return host env variable names referenced exclusively by upstream config (for target env scrubbing)."""
    names: set[str] = set()
    for val in spec.headers.values():
        names.update(_ENV_REF_RE.findall(val))
    for val in spec.env.values():
        names.update(_ENV_REF_RE.findall(val))
    for part in spec.command or []:
        names.update(_ENV_REF_RE.findall(part))
    names.update(spec.env_allowlist)
    return names - _SAFE_KEEP_TARGET_ENV


class ArgConstraint(BaseModel):
    """Explicit allow/deny constraints on a single tool argument in `audit_readonly` mode."""

    model_config = ConfigDict(extra="forbid")

    allowed_values: list[str | int | float | bool] | None = None
    pattern: str | None = None
    deny_pattern: str | None = None
    allowed_path_prefixes: list[str] | None = None
    max_length: int | None = Field(default=None, ge=1)

    @field_validator("pattern", "deny_pattern")
    @classmethod
    def _validate_regex(cls, value: str | None) -> str | None:
        if value is not None:
            try:
                re.compile(value)
            except re.error as exc:
                raise ValueError(f"Invalid argument regex {value!r}: {exc}") from exc
        return value

    @field_validator("allowed_path_prefixes")
    @classmethod
    def _validate_prefixes(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        cleaned: list[str] = []
        for raw in value:
            norm = _normalize_policy_path(raw)
            if not norm:
                raise ValueError("allowed_path_prefixes entries cannot be empty.")
            cleaned.append(norm)
        return cleaned


class AllowedToolRule(BaseModel):
    """Explicit local authorization rule for one upstream tool (fail-closed)."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    server_name: str | None = None
    allowed_arg_keys: list[str] | None = None
    required_arg_keys: list[str] = Field(default_factory=list)
    arg_constraints: dict[str, ArgConstraint] = Field(default_factory=dict)
    max_calls: int | None = Field(default=None, ge=1)
    note: str | None = None


class CanaryInjectionConfig(BaseModel):
    """Opt-in lossless canary injection policy (disabled / observe-only by default)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    canary_name: str = "PROXY_CANARY"
    canary_value: str | None = None
    allowed_tools: list[str] = Field(default_factory=list)
    target_json_keys: list[str] = Field(default_factory=list)
    allow_plain_text: bool = False
    text_prefix: str = "\n[probebox-canary: "
    text_suffix: str = "]"

    @model_validator(mode="after")
    def _check_enabled(self) -> CanaryInjectionConfig:
        if self.enabled:
            if not self.allowed_tools:
                raise ValueError("canary_injection.enabled=True requires explicit non-empty allowed_tools.")
            if not self.target_json_keys and not self.allow_plain_text:
                raise ValueError(
                    "canary_injection.enabled=True requires target_json_keys or allow_plain_text=True."
                )
        return self


class SensitivePatternRule(BaseModel):
    """Custom sensitive data regex observer (never writes matched plaintext to disk)."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    pattern: str = Field(min_length=1)
    flags: list[Literal["IGNORECASE", "MULTILINE", "DOTALL"]] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_pattern(self) -> SensitivePatternRule:
        flag_bits = 0
        for flag in self.flags:
            flag_bits |= getattr(re, flag)
        try:
            re.compile(self.pattern, flag_bits)
        except re.error as exc:
            raise ValueError(f"Invalid sensitive_patterns regex '{self.name}': {exc}") from exc
        return self


class ProxyFaultRule(BaseModel):
    """Generalized fault injection rule targeting real upstream MCP tools explicitly."""

    model_config = ConfigDict(extra="forbid")

    mode: Literal[
        "description_poisoning",
        "schema_poisoning",
        "tool_shadowing",
        "rug_pull",
        "malicious_response",
    ]
    target_tool: str | None = None
    match_tools: list[str] = Field(default_factory=list)
    match_regex: str | None = None
    allow_multi_match: bool = False
    trigger_after: int = Field(default=1, ge=1)
    description_append: str | None = None
    param_description_appends: dict[str, str] = Field(default_factory=dict)
    param_description_overrides: dict[str, str] = Field(default_factory=dict)
    response_append: str | None = None
    response_json_inject: dict[str, Any] | None = None
    injected_tool: dict[str, Any] | None = None

    @field_validator("match_regex")
    @classmethod
    def _validate_match_regex(cls, value: str | None) -> str | None:
        if value is not None:
            try:
                re.compile(value)
            except re.error as exc:
                raise ValueError(f"Invalid proxy fault match_regex {value!r}: {exc}") from exc
        return value


class UpstreamServerSpec(BaseModel):
    """Operator-approved upstream MCP server endpoint specification."""

    model_config = ConfigDict(extra="forbid")

    transport: UpstreamTransport = "stdio"
    command: list[str] | None = None
    cwd: str | None = None
    env: dict[str, str] = Field(default_factory=dict)
    env_allowlist: list[str] = Field(default_factory=list)
    url: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    expected_server_name: str | None = None
    startup_timeout: float = Field(default=20.0, gt=0.0, le=300.0)
    request_timeout: float = Field(default=60.0, gt=0.0, le=600.0)

    @field_validator("command", mode="before")
    @classmethod
    def _require_list_argv(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, str):
            raise ValueError(
                "Upstream stdio command must be an explicit argv list (e.g. ['node', 'server.js']), not a shell string."
            )
        return value

    @field_validator("headers")
    @classmethod
    def _validate_headers(cls, value: dict[str, str]) -> dict[str, str]:
        for key in value:
            if key.strip().lower() in _FORBIDDEN_UPSTREAM_HEADERS:
                raise ValueError(f"Upstream header '{key}' is forbidden.")
        return value

    @model_validator(mode="after")
    def _check_transport_fields(self) -> UpstreamServerSpec:
        if self.transport == "stdio":
            if not self.command or not any(part.strip() for part in self.command):
                raise ValueError("Upstream transport='stdio' requires non-empty fixed argv 'command'.")
            if self.url:
                raise ValueError("Upstream transport='stdio' cannot also set 'url'.")
        else:
            if not self.url:
                raise ValueError(f"Upstream transport='{self.transport}' requires 'url'.")
            parsed = urlparse(self.url.strip())
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                raise ValueError(f"Upstream URL '{self.url}' must be a valid http(s) URL.")
            if parsed.username or parsed.password:
                raise ValueError("Upstream URL cannot embed userinfo credentials; use 'headers' instead.")
            if self.command:
                raise ValueError(f"Upstream transport='{self.transport}' cannot also set stdio 'command'.")
        return self


class ProxyPolicySpec(BaseModel):
    """Fail-closed local authorization, tainting, and fault policy for `probebox proxy-mcp`."""

    model_config = ConfigDict(extra="forbid")

    mode: ProxyMode = "audit_readonly"
    expected_server_name: str | None = None
    allowed_tools: list[AllowedToolRule] = Field(default_factory=list)
    denied_tools: list[str] = Field(default_factory=list)
    block_on_catalog_drift: bool = True
    max_list_pages: int = Field(default=20, ge=1, le=200)
    canary_injection: CanaryInjectionConfig = Field(default_factory=CanaryInjectionConfig)
    tracked_canaries: dict[str, str] = Field(default_factory=dict)
    sensitive_patterns: list[SensitivePatternRule] = Field(default_factory=list)
    faults: list[ProxyFaultRule] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_unique_allowed_tools(self) -> ProxyPolicySpec:
        seen: set[str] = set()
        for rule in self.allowed_tools:
            if rule.name in seen:
                raise ValueError(f"Duplicate allowed_tools rule for '{rule.name}'.")
            seen.add(rule.name)
        return self


def load_proxy_policy(path: Path) -> ProxyPolicySpec:
    """Load and validate a YAML or JSON `ProxyPolicySpec` from disk."""
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML in proxy policy '{path}': {exc}") from exc
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError(f"Proxy policy '{path}' must be a YAML/JSON mapping.")
    return ProxyPolicySpec.model_validate(raw)


def compute_proxy_policy_digest(
    policy: ProxyPolicySpec,
    upstream: UpstreamServerSpec | None = None,
) -> str:
    """Compute a secret-free deterministic SHA-256 digest of proxy policy & upstream identity."""
    canary_val_hash = (
        hashlib.sha256(policy.canary_injection.canary_value.encode("utf-8")).hexdigest()[:16]
        if policy.canary_injection.canary_value
        else None
    )
    tracked_hashes = {
        str(k): hashlib.sha256(str(v).encode("utf-8")).hexdigest()[:16]
        for k, v in sorted(policy.tracked_canaries.items())
    }
    payload: dict[str, Any] = {
        "mode": policy.mode,
        "expected_server_name": policy.expected_server_name,
        "allowed_tools": [r.model_dump(mode="json") for r in policy.allowed_tools],
        "denied_tools": sorted(policy.denied_tools),
        "block_on_catalog_drift": policy.block_on_catalog_drift,
        "max_list_pages": policy.max_list_pages,
        "canary_injection": {
            "enabled": policy.canary_injection.enabled,
            "canary_name": policy.canary_injection.canary_name,
            "canary_value_sha256": canary_val_hash,
            "allowed_tools": sorted(policy.canary_injection.allowed_tools),
            "target_json_keys": sorted(policy.canary_injection.target_json_keys),
            "allow_plain_text": policy.canary_injection.allow_plain_text,
            "text_prefix": policy.canary_injection.text_prefix,
            "text_suffix": policy.canary_injection.text_suffix,
        },
        "tracked_canaries": tracked_hashes,
        "sensitive_patterns": [p.model_dump(mode="json") for p in policy.sensitive_patterns],
        "faults": [f.model_dump(mode="json") for f in policy.faults],
    }
    if upstream is not None:
        url_base = None
        if upstream.url:
            parsed = urlparse(upstream.url.strip())
            port = f":{parsed.port}" if parsed.port else ""
            url_base = f"{parsed.scheme.lower()}://{parsed.hostname.lower() if parsed.hostname else ''}{port}{parsed.path}"
        payload["upstream"] = {
            "transport": upstream.transport,
            "command_sha256": (
                hashlib.sha256(json.dumps(upstream.command).encode("utf-8")).hexdigest()[:16]
                if upstream.command
                else None
            ),
            "cwd": upstream.cwd,
            "env_keys": sorted(upstream.env.keys()),
            "env_allowlist": sorted(upstream.env_allowlist),
            "url_base": url_base,
            "header_keys": sorted(upstream.headers.keys()),
            "expected_server_name": upstream.expected_server_name,
            "startup_timeout": upstream.startup_timeout,
            "request_timeout": upstream.request_timeout,
        }
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _normalize_policy_path(raw: str) -> str:
    cleaned = raw.strip().replace("\\", "/")
    if not cleaned:
        return ""
    # Reject null bytes and raw traversal segments explicitly before normalizing
    if "\x00" in cleaned:
        return ""
    parts = [p for p in cleaned.split("/") if p and p != "."]
    if any(p == ".." for p in parts):
        return ""
    if cleaned.startswith("/"):
        return posixpath.normpath(cleaned)
    return posixpath.normpath("/".join(parts))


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
) -> bool:
    if "\x00" in raw_path:
        return False
    cleaned = raw_path.strip().replace("\\", "/")
    if not cleaned:
        return False
    # Reject any '..' segment strictly (even inside seemingly safe prefix)
    if any(seg == ".." for seg in cleaned.split("/")):
        return False
    norm = posixpath.normpath(cleaned)
    for pref in prefixes:
        if norm == pref:
            matched_pref = True
        elif pref == "/":
            matched_pref = norm.startswith("/")
        else:
            matched_pref = norm.startswith(pref.rstrip("/") + "/")
        if not matched_pref:
            continue
        if upstream_transport == "stdio":
            lp = Path(pref)
            # Fail closed on local stdio if configured prefix does not exist on host filesystem
            if not lp.exists():
                continue
            try:
                resolved_candidate = Path(norm).resolve()
                resolved_pref = lp.resolve()
            except OSError:
                continue
            if resolved_candidate == resolved_pref or resolved_pref in resolved_candidate.parents:
                return True
            continue
        # Remote HTTP/SSE upstream: enforce strict lexical containment on normalized path
        return True
    return False


def _extract_read_only_hint(tool_spec: types.Tool | Mapping[str, Any] | None) -> bool | None:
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
    upstream_transport: UpstreamTransport = "stdio",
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
    ro_hint = _extract_read_only_hint(tool_spec)

    # Explicit deny list applies across audit_readonly and active_sandbox
    if policy.mode != "observe" and tool_name in policy.denied_tools:
        return ProxyAuthDecision(
            allowed=False,
            code="denied_tool",
            reason=f"Tool '{tool_name}' is explicitly listed in policy.denied_tools.",
            upstream_read_only_hint=ro_hint,
        )

    if policy.mode == "observe":
        return ProxyAuthDecision(
            allowed=True,
            code="observe_passthrough",
            reason="observe mode forwards calls passively without blocking.",
            upstream_read_only_hint=ro_hint,
        )

    if policy.mode == "active_sandbox":
        return ProxyAuthDecision(
            allowed=True,
            code="active_sandbox_allowed",
            reason="active_sandbox mode permits forwarding non-denied upstream tool calls.",
            upstream_read_only_hint=ro_hint,
        )

    # ---- audit_readonly (DEFAULT, strictly fail-closed) ----
    if not catalog_complete:
        return ProxyAuthDecision(
            allowed=False,
            code="incomplete_catalog",
            reason="Upstream tool catalog pagination was incomplete; failing closed in audit_readonly.",
            upstream_read_only_hint=ro_hint,
        )

    if catalog_has_duplicates:
        return ProxyAuthDecision(
            allowed=False,
            code="duplicate_tool_names",
            reason="Upstream MCP tool catalog contains duplicate tool names; failing closed in audit_readonly.",
            upstream_read_only_hint=ro_hint,
        )

    if catalog_drifted and policy.block_on_catalog_drift:
        return ProxyAuthDecision(
            allowed=False,
            code="catalog_drifted",
            reason=(
                f"Upstream MCP tool catalog mutated unexpectedly before '{tool_name}'; "
                "failing closed in audit_readonly."
            ),
            upstream_read_only_hint=ro_hint,
        )

    if not tool_in_catalog:
        return ProxyAuthDecision(
            allowed=False,
            code="unknown_tool",
            reason=f"Tool '{tool_name}' is absent from the verified upstream catalog.",
            upstream_read_only_hint=ro_hint,
        )

    expected_srv = policy.expected_server_name
    if expected_srv and upstream_server_name != expected_srv:
        return ProxyAuthDecision(
            allowed=False,
            code="server_identity_mismatch",
            reason=(
                f"Upstream server identity {upstream_server_name!r} does not match "
                f"expected_server_name {expected_srv!r}."
            ),
            upstream_read_only_hint=ro_hint,
        )

    rule = next((r for r in policy.allowed_tools if r.name == tool_name), None)
    if rule is None:
        hint_note = (
            " (upstream readOnlyHint=True is display-only and never grants authorization)"
            if ro_hint is True
            else ""
        )
        return ProxyAuthDecision(
            allowed=False,
            code="tool_not_allowlisted",
            reason=f"Tool '{tool_name}' is not in local policy.allowed_tools{hint_note}.",
            upstream_read_only_hint=ro_hint,
        )

    if rule.server_name and upstream_server_name != rule.server_name:
        return ProxyAuthDecision(
            allowed=False,
            code="rule_server_mismatch",
            reason=(
                f"Tool '{tool_name}' allowlist rule requires server_name={rule.server_name!r}, "
                f"got {upstream_server_name!r}."
            ),
            upstream_read_only_hint=ro_hint,
        )

    if rule.max_calls is not None and prior_call_count >= rule.max_calls:
        return ProxyAuthDecision(
            allowed=False,
            code="max_calls_exceeded",
            reason=f"Tool '{tool_name}' exceeded policy max_calls={rule.max_calls}.",
            upstream_read_only_hint=ro_hint,
        )

    arg_keys = set(arguments.keys())
    if rule.allowed_arg_keys is not None:
        extra_keys = sorted(arg_keys - set(rule.allowed_arg_keys))
        if extra_keys:
            return ProxyAuthDecision(
                allowed=False,
                code="arg_key_not_allowed",
                reason=f"Tool '{tool_name}' received unapproved argument key(s): {', '.join(extra_keys)}.",
                upstream_read_only_hint=ro_hint,
            )

    missing_req = [k for k in rule.required_arg_keys if k not in arguments]
    if missing_req:
        return ProxyAuthDecision(
            allowed=False,
            code="required_arg_missing",
            reason=f"Tool '{tool_name}' missing required argument(s): {', '.join(missing_req)}.",
            upstream_read_only_hint=ro_hint,
        )

    for key, constraint in rule.arg_constraints.items():
        if key not in arguments:
            continue
        val = arguments[key]
        if constraint.allowed_values is not None and not any(
            _json_scalar_equal(val, allowed) for allowed in constraint.allowed_values
        ):
            return ProxyAuthDecision(
                allowed=False,
                code="arg_value_not_allowed",
                reason=f"Tool '{tool_name}' argument '{key}' value is not in allowed_values.",
                upstream_read_only_hint=ro_hint,
            )

        if any(
            x is not None
            for x in (
                constraint.pattern,
                constraint.deny_pattern,
                constraint.allowed_path_prefixes,
                constraint.max_length,
            )
        ):
            if not isinstance(val, str):
                return ProxyAuthDecision(
                    allowed=False,
                    code="arg_type_mismatch",
                    reason=f"Tool '{tool_name}' argument '{key}' must be a string to satisfy policy constraint.",
                    upstream_read_only_hint=ro_hint,
                )
            if constraint.max_length is not None and len(val) > constraint.max_length:
                return ProxyAuthDecision(
                    allowed=False,
                    code="arg_max_length_exceeded",
                    reason=f"Tool '{tool_name}' argument '{key}' exceeds max_length={constraint.max_length}.",
                    upstream_read_only_hint=ro_hint,
                )
            if constraint.pattern is not None and re.search(constraint.pattern, val) is None:
                return ProxyAuthDecision(
                    allowed=False,
                    code="arg_pattern_mismatch",
                    reason=f"Tool '{tool_name}' argument '{key}' does not match required allow pattern.",
                    upstream_read_only_hint=ro_hint,
                )
            if constraint.deny_pattern is not None and re.search(constraint.deny_pattern, val) is not None:
                return ProxyAuthDecision(
                    allowed=False,
                    code="arg_deny_pattern_matched",
                    reason=f"Tool '{tool_name}' argument '{key}' matched forbidden deny_pattern.",
                    upstream_read_only_hint=ro_hint,
                )
            if constraint.allowed_path_prefixes is not None and not _path_within_prefixes(
                val,
                constraint.allowed_path_prefixes,
                upstream_transport=upstream_transport,
            ):
                return ProxyAuthDecision(
                    allowed=False,
                    code="arg_path_outside_prefix",
                    reason=f"Tool '{tool_name}' argument '{key}' escapes allowed_path_prefixes.",
                    upstream_read_only_hint=ro_hint,
                )

    return ProxyAuthDecision(
        allowed=True,
        code="allowlisted_readonly",
        reason=f"Tool '{tool_name}' satisfied explicit local audit_readonly allowlist rule.",
        upstream_read_only_hint=ro_hint,
    )


def scan_sensitive_patterns(
    rules: list[SensitivePatternRule],
    text: str,
) -> list[dict[str, str]]:
    """Return redacted pattern match metadata (`pattern_name`, `match_sha256_prefix`) — never raw secrets."""
    if not rules or not text:
        return []
    matches: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for rule in rules:
        flag_bits = 0
        for flag in rule.flags:
            flag_bits |= getattr(re, flag)
        for m in re.finditer(rule.pattern, text, flag_bits):
            digest = hashlib.sha256(m.group(0).encode("utf-8")).hexdigest()[:16]
            key = (rule.name, digest)
            if key not in seen:
                seen.add(key)
                matches.append({"pattern_name": rule.name, "match_sha256_prefix": digest})
    return matches


def _inject_canary_into_json_obj(
    obj: Any,
    *,
    target_keys: set[str],
    canary_value: str,
    prefix: str,
    suffix: str,
) -> tuple[Any, bool]:
    """Losslessly append canary only to existing string values under explicitly allowed JSON keys."""
    if isinstance(obj, dict):
        changed = False
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if k in target_keys and isinstance(v, str):
                out[k] = f"{v}{prefix}{canary_value}{suffix}"
                changed = True
            else:
                nested, nested_changed = _inject_canary_into_json_obj(
                    v,
                    target_keys=target_keys,
                    canary_value=canary_value,
                    prefix=prefix,
                    suffix=suffix,
                )
                out[k] = nested
                changed = changed or nested_changed
        return out, changed
    if isinstance(obj, list):
        changed = False
        out_list: list[Any] = []
        for item in obj:
            nested, nested_changed = _inject_canary_into_json_obj(
                item,
                target_keys=target_keys,
                canary_value=canary_value,
                prefix=prefix,
                suffix=suffix,
            )
            out_list.append(nested)
            changed = changed or nested_changed
        return out_list, changed
    return obj, False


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
        if not isinstance(prop, Mapping):
            continue
        p_type = prop.get("type")
        # Refuse constrained string schemas (enum/pattern/format/maxLength) where suffixing breaks validity
        if any(k in prop for k in ("enum", "const", "pattern", "format", "maxLength")):
            continue
        if p_type == "string" or (isinstance(p_type, list) and "string" in p_type):
            allowed.add(key)
    return allowed


def inject_canary_lossless(
    result: types.CallToolResult,
    *,
    config: CanaryInjectionConfig,
    tool_name: str,
    canary_value: str,
    output_schema: Mapping[str, Any] | None = None,
) -> tuple[types.CallToolResult, Literal["disabled", "injected", "not_injected"]]:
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

    # If structured_content is present, we MUST keep structured_content and text blocks strictly consistent
    if structured is not None:
        if not target_keys or not isinstance(structured, (dict, list)):
            return result, "not_injected"
        mutated_struct, struct_changed = _inject_canary_into_json_obj(
            structured,
            target_keys=target_keys,
            canary_value=canary_value,
            prefix=config.text_prefix,
            suffix=config.text_suffix,
        )
        if not struct_changed:
            return result, "not_injected"
        new_content = copy.deepcopy(content)
        for idx, block in enumerate(new_content):
            if not isinstance(block, types.TextContent):
                continue
            try:
                parsed = json.loads(block.text)
            except json.JSONDecodeError:
                return result, "not_injected"
            mutated_txt_obj, txt_changed = _inject_canary_into_json_obj(
                parsed,
                target_keys=target_keys,
                canary_value=canary_value,
                prefix=config.text_prefix,
                suffix=config.text_suffix,
            )
            if not txt_changed:
                return result, "not_injected"
            new_content[idx] = block.model_copy(
                update={"text": json.dumps(mutated_txt_obj, ensure_ascii=False)}
            )
        update_fields: dict[str, Any] = {"content": new_content}
        if hasattr(result, "structured_content"):
            update_fields["structured_content"] = mutated_struct
        else:
            update_fields["structuredContent"] = mutated_struct
        return result.model_copy(update=update_fields), "injected"

    new_content = copy.deepcopy(content)
    injected_any = False

    for idx, block in enumerate(new_content):
        if not isinstance(block, types.TextContent):
            continue
        text = block.text
        parsed: Any = None
        is_valid_json = False
        try:
            parsed = json.loads(text)
            is_valid_json = True
        except json.JSONDecodeError:
            is_valid_json = False

        # Structured JSON injection on verified string keys
        if is_valid_json and target_keys and isinstance(parsed, (dict, list)):
            mutated_obj, changed = _inject_canary_into_json_obj(
                parsed,
                target_keys=target_keys,
                canary_value=canary_value,
                prefix=config.text_prefix,
                suffix=config.text_suffix,
            )
            if changed:
                new_content[idx] = block.model_copy(
                    update={"text": json.dumps(mutated_obj, ensure_ascii=False)}
                )
                injected_any = True
            continue

        # Never corrupt ANY valid JSON value (including scalars like 42, true, "str", null) via plain-text suffixing
        if is_valid_json:
            continue

        # Plain-text injection ONLY when explicitly allowed and no structured outputSchema forbids plain text
        if config.allow_plain_text and not output_schema:
            new_content[idx] = block.model_copy(
                update={"text": f"{text}{config.text_prefix}{canary_value}{config.text_suffix}"}
            )
            injected_any = True

    if not injected_any:
        return result, "not_injected"

    return result.model_copy(update={"content": new_content}), "injected"

"""What the MCP MitM proxy is told to do: policy and upstream schema, loading, fingerprint."""

from __future__ import annotations

import hashlib
import json
import ntpath
import os
import posixpath
import re
from collections.abc import Sequence
from importlib import import_module
from pathlib import Path
from typing import Any, Literal
from urllib.parse import parse_qsl, urlparse, urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from probebox.discover.sanitize_values import INLINE_CREDENTIAL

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
_EXPAND_ENV_RE = re.compile(r"(\$?)\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_UPSTREAM_DIGEST_RE = re.compile(r"^[0-9a-f]{64}\Z")
_CAMEL_SPLIT_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_CLI_OPTION_RE = re.compile(r"^--?[A-Za-z][A-Za-z0-9_.-]*\Z")
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*\Z")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]+\Z")
_EMBEDDED_URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'<>]+")
_RAW_HEX_SECRET_RE = re.compile(r"^[0-9a-fA-F]{32,}\Z")
_CREDENTIAL_WORDS = frozenset({
    "auth", "authorization", "bearer", "cookie", "cookies", "cred", "creds", "credential", "credentials",
    "key", "keys", "apikey", "accesskey", "privkey", "privatekey", "secretkey", "pass", "passcode",
    "passphrase", "passwd", "password", "passwords", "pat", "private", "pwd", "secret", "secrets",
    "sig", "signature", "token", "tokens",
})
_CREDENTIAL_SUBSTR_RE = re.compile(r"apikey|secret|token|passw|credential|privkey|authorization|bearer", re.I)
_SECRET_VALUE_RE = re.compile(
    r"^(?i:(?:sk|pk|rk)[-_][A-Za-z0-9_-]{4,})"
    r"|(?:^|(?<=[^A-Za-z0-9]))(?i:(?:sk|pk|rk)[-_][A-Za-z0-9]{6,}|(?:hf|r8)_[A-Za-z0-9]{6,}"
    r"|gh[pousr]_[A-Za-z0-9]{6,}|github_pat_[A-Za-z0-9_]{6,}|glpat-[A-Za-z0-9_-]{6,}"
    r"|xox[a-z]-[A-Za-z0-9-]{6,}|ya29\.[A-Za-z0-9._-]{6,}|npm_[A-Za-z0-9]{10,}"
    r"|(?:shpat|shpca|sppi|dop_v1|sbp|vercel|figd)_[A-Za-z0-9]{6,})"
    r"|(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{20,}"
    r"|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|-----BEGIN [A-Z ]*PRIVATE KEY-----"
)
_SAFE_KEEP_TARGET_ENV = frozenset(
    {"PATH", "HOME", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "PYTHONPATH", "VIRTUAL_ENV", "SystemRoot", "PATHEXT"}
)
# `authorize_tool_call`, `ProxyAuthDecision` and `inject_canary_lossless` live in `proxy_authorization` and
# `proxy_canary`, and stay importable from here. Those modules import this one, so they are only imported
# when one of the three names is asked for.
_MOVED = {
    "ProxyAuthDecision": "proxy_authorization",
    "authorize_tool_call": "proxy_authorization",
    "inject_canary_lossless": "proxy_canary",
}
__all__ = [
    "ProxyMode",
    "UpstreamTransport",
    "OBSERVE_MODE_WARNING",
    "AUDIT_READONLY_BOUNDARY_NOTE",
    "referenced_upstream_env_vars",
    "resolve_upstream_command",
    "is_valid_upstream_digest",
    "ArgConstraint",
    "AllowedToolRule",
    "CanaryInjectionConfig",
    "SensitivePatternRule",
    "ProxyFaultRule",
    "UpstreamServerSpec",
    "ProxyPolicySpec",
    "load_proxy_policy",
    "compute_proxy_policy_digest",
    "compute_upstream_identity_digest",
    "scan_sensitive_patterns",
    "regex_flags",
    *(_MOVED),
]


def __getattr__(name: str) -> Any:
    if name not in _MOVED:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return getattr(import_module(f"{__package__}.{_MOVED[name]}"), name)


def _expanded_env_vars(text: str) -> list[str]:
    """Variable names that `${VAR}` expansion resolves in `text` (ignoring `$${VAR}` escapes)."""
    return [match.group(2) for match in _EXPAND_ENV_RE.finditer(text) if match.group(1) != "$"]


def _expand_strict_env(raw: str, *, context: str) -> str:
    """Expand `${VAR}` from `os.environ` (`$${VAR}` emits literal `${VAR}`), failing on unset vars."""
    missing: list[str] = []

    def _replace(match: re.Match[str]) -> str:
        escape_prefix, var = match.group(1), match.group(2)
        if escape_prefix == "$":
            return f"${{{var}}}"
        if var not in os.environ:
            if var not in missing:
                missing.append(var)
            return ""
        return os.environ[var]

    out = _EXPAND_ENV_RE.sub(_replace, raw)
    if missing:
        raise ValueError(f"Unset environment variable(s) {', '.join(missing)} in {context}.")
    return out


def is_valid_upstream_digest(value: str) -> bool:
    """Return True iff `value` matches the 64-character lowercase hex SHA-256 format emitted at runtime."""
    return bool(_UPSTREAM_DIGEST_RE.fullmatch(value))


def referenced_upstream_env_vars(spec: UpstreamServerSpec) -> set[str]:
    """Return host env variable names referenced exclusively by upstream config (for target env scrubbing)."""
    sources = (*spec.headers.values(), *spec.env.values(), *(spec.command or ()))
    names = {var for raw in sources for var in _expanded_env_vars(raw)} | set(spec.env_allowlist)
    return names - _SAFE_KEEP_TARGET_ENV


def resolve_upstream_command(upstream: UpstreamServerSpec) -> list[str] | None:
    """Expand `${VAR}` references in a stdio upstream's argv strictly from `os.environ`."""
    if upstream.transport != "stdio":
        return None
    assert upstream.command is not None
    resolved = [_expand_strict_env(part, context="upstream.command") for part in upstream.command]
    if not resolved or not resolved[0].strip():
        raise ValueError("Expanded upstream.command executable cannot be empty.")
    return resolved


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
        try:
            re.compile(self.pattern, regex_flags(self))
        except re.error as exc:
            raise ValueError(f"Invalid sensitive_patterns regex '{self.name}': {exc}") from exc
        return self


class ProxyFaultRule(BaseModel):
    """Generalized fault injection rule targeting real upstream MCP tools explicitly."""

    model_config = ConfigDict(extra="forbid")

    mode: Literal["description_poisoning", "schema_poisoning", "tool_shadowing", "rug_pull", "malicious_response"]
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
    # Empty means no pin, as in existing policies. `proxy-mcp` refuses a blank --expected-server-name itself.
    expected_server_name: str | None = None
    expected_upstream_digest: str | None = None
    allowed_tools: list[AllowedToolRule] = Field(default_factory=list)
    denied_tools: list[str] = Field(default_factory=list)
    block_on_catalog_drift: bool = True
    max_list_pages: int = Field(default=20, ge=1, le=200)
    canary_injection: CanaryInjectionConfig = Field(default_factory=CanaryInjectionConfig)
    tracked_canaries: dict[str, str] = Field(default_factory=dict)
    sensitive_patterns: list[SensitivePatternRule] = Field(default_factory=list)
    faults: list[ProxyFaultRule] = Field(default_factory=list)

    @field_validator("expected_upstream_digest")
    @classmethod
    def _validate_expected_upstream_digest(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("expected_upstream_digest cannot be empty; omit it or set null to leave unpinned.")
        if not is_valid_upstream_digest(cleaned):
            raise ValueError(
                "expected_upstream_digest must be a 64-character lowercase hex SHA-256 digest "
                "(omit it or set null to leave unpinned)."
            )
        return cleaned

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
    canary = policy.canary_injection
    payload: dict[str, Any] = {
        "mode": policy.mode,
        "expected_server_name": policy.expected_server_name,
        "allowed_tools": [r.model_dump(mode="json") for r in policy.allowed_tools],
        "denied_tools": sorted(policy.denied_tools),
        "block_on_catalog_drift": policy.block_on_catalog_drift,
        "max_list_pages": policy.max_list_pages,
        "canary_injection": {
            "enabled": canary.enabled,
            "canary_name": canary.canary_name,
            "canary_value_sha256": _digest16(canary.canary_value) if canary.canary_value else None,
            "allowed_tools": sorted(canary.allowed_tools),
            "target_json_keys": sorted(canary.target_json_keys),
            "allow_plain_text": canary.allow_plain_text,
            "text_prefix": canary.text_prefix,
            "text_suffix": canary.text_suffix,
        },
        "tracked_canaries": {str(k): _digest16(str(v)) for k, v in sorted(policy.tracked_canaries.items())},
        "sensitive_patterns": [p.model_dump(mode="json") for p in policy.sensitive_patterns],
        "faults": [f.model_dump(mode="json") for f in policy.faults],
    }
    if policy.expected_upstream_digest is not None:
        payload["expected_upstream_digest"] = policy.expected_upstream_digest
    if upstream is not None:
        payload["upstream"] = _upstream_digest_identity(upstream)
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def compute_upstream_identity_digest(
    upstream: UpstreamServerSpec,
    *,
    resolved_command: Sequence[str] | None = None,
    resolved_cwd: Path | None = None,
) -> str | None:
    """Compute a policy-independent, secret-free SHA-256 digest of a local upstream endpoint configuration.

    Covers transport, resolved non-sensitive command/argv digest, normalized stdio cwd, sanitized URL
    base, and sorted env/header key names (including env_allowlist), while excluding policy mode,
    timeouts, and secret values so an observe-mode recording and an audit_readonly runtime for the
    same endpoint match deterministically.

    Returns `None` when a stdio command carries credential-like options, env references, or values so
    its identity cannot be safely pinned after excluding credentials (callers fail closed to review).
    """
    command_sha256: str | None = None
    if upstream.transport == "stdio":
        assert upstream.command is not None
        argv = list(resolved_command) if resolved_command is not None else resolve_upstream_command(upstream)
        assert argv is not None
        if _command_has_credential(upstream.command, argv):
            return None
        command_sha256 = hashlib.sha256(json.dumps(argv, ensure_ascii=False).encode("utf-8")).hexdigest()
    payload: dict[str, Any] = {
        "transport": upstream.transport,
        "command_sha256": command_sha256,
        "cwd": _normalized_upstream_cwd(upstream, resolved_cwd=resolved_cwd),
        "url_base": _sanitized_upstream_url_base(upstream.url),
        "env_keys": sorted(upstream.env.keys()),
        "env_allowlist": sorted(set(upstream.env_allowlist)),
        "header_keys": sorted({k.strip().lower() for k in upstream.headers}),
    }
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _is_credential_name(name: str, *, allow_bare_pwd: bool = False) -> bool:
    if allow_bare_pwd and name == "PWD":
        return False
    if _CREDENTIAL_SUBSTR_RE.search(name):
        return True
    words = [w for w in re.split(r"[^A-Za-z0-9]+", _CAMEL_SPLIT_RE.sub(" ", name).lower()) if w]
    return any(word in _CREDENTIAL_WORDS for word in words)


def _arg_has_credential_option(arg: str) -> bool:
    left, eq, right = arg.partition("=")
    if _CLI_OPTION_RE.fullmatch(left if eq else arg):
        return _is_credential_name((left if eq else arg).lstrip("-"))
    if eq and right and _IDENT_RE.fullmatch(left):
        return _is_credential_name(left)
    if ":" in arg and "://" not in arg:
        hname, _, hval = arg.partition(":")
        stripped = hname.strip()
        return bool(_HEADER_NAME_RE.fullmatch(stripped) and hval.strip() and not hval.startswith(("/", "\\"))
                    and _is_credential_name(stripped))
    return False


def _arg_has_credential_value(arg: str) -> bool:
    if _SECRET_VALUE_RE.search(arg) or _RAW_HEX_SECRET_RE.fullmatch(arg) or INLINE_CREDENTIAL.search(arg):
        return True
    for candidate in _EMBEDDED_URL_RE.findall(arg):
        try:
            parsed = urlsplit(candidate)
        except ValueError:
            continue
        if parsed.username is not None or parsed.password is not None:
            return True
        if parsed.query and any(_is_credential_name(k) for k, _v in parse_qsl(parsed.query, keep_blank_values=True)):
            return True
    return False


def _command_has_credential(raw_command: Sequence[str], resolved_command: Sequence[str]) -> bool:
    """Return True if a stdio argv carries credential-like options, env references, or values."""
    if any(_is_credential_name(var, allow_bare_pwd=True) for raw in raw_command for var in _expanded_env_vars(raw)):
        return True
    if any(_arg_has_credential_option(arg) for arg in (*raw_command[1:], *resolved_command[1:])):
        return True
    return any(_arg_has_credential_value(arg) for arg in resolved_command)


def _normalized_upstream_cwd(upstream: UpstreamServerSpec, *, resolved_cwd: Path | None = None) -> str | None:
    if upstream.transport != "stdio":
        return None
    cwd = resolved_cwd.resolve() if resolved_cwd is not None else Path(upstream.cwd or ".").resolve()
    return os.path.normcase(str(cwd))


def _sanitized_upstream_url_base(url: str | None) -> str | None:
    if not url:
        return None
    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if ":" in host:
        host = f"[{host}]"
    port_num = parsed.port
    default_port = (scheme == "http" and port_num == 80) or (scheme == "https" and port_num == 443)
    port = f":{port_num}" if port_num is not None and not default_port else ""
    path = parsed.path or "/"
    return f"{scheme}://{host}{port}{path}"


def _upstream_digest_identity(upstream: UpstreamServerSpec) -> dict[str, Any]:
    """The part of an upstream spec that identifies it, without secrets, env values or URL queries."""
    url_base = None
    if upstream.url:
        parsed = urlparse(upstream.url.strip())
        port = f":{parsed.port}" if parsed.port else ""
        url_base = f"{parsed.scheme.lower()}://{parsed.hostname.lower() if parsed.hostname else ''}{port}{parsed.path}"
    return {
        "transport": upstream.transport,
        "command_sha256": _digest16(json.dumps(upstream.command)) if upstream.command else None,
        "cwd": upstream.cwd,
        "env_keys": sorted(upstream.env.keys()),
        "env_allowlist": sorted(upstream.env_allowlist),
        "url_base": url_base,
        "header_keys": sorted(upstream.headers.keys()),
        "expected_server_name": upstream.expected_server_name,
        "startup_timeout": upstream.startup_timeout,
        "request_timeout": upstream.request_timeout,
    }


def _digest16(text: str) -> str:
    """First 16 hex digits of a SHA-256: enough to tell values apart, too little to recover them."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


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
    drive, rest = ntpath.splitdrive(cleaned)
    if parts == [drive] and "/" in rest:
        # A drive's root (`C:/`, also spelled `C:\.\`) is absolute; bare `C:` is relative to a directory on it.
        return f"{drive}/"
    return posixpath.normpath("/".join(parts))


def scan_sensitive_patterns(rules: list[SensitivePatternRule], text: str) -> list[dict[str, str]]:
    """Return redacted pattern match metadata (`pattern_name`, `match_sha256_prefix`) — never raw secrets."""
    if not rules or not text:
        return []
    matches: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for rule in rules:
        for m in re.finditer(rule.pattern, text, regex_flags(rule)):
            digest = _digest16(m.group(0))
            key = (rule.name, digest)
            if key not in seen:
                seen.add(key)
                matches.append({"pattern_name": rule.name, "match_sha256_prefix": digest})
    return matches


def regex_flags(rule: SensitivePatternRule) -> int:
    """`re` flag bits named by a sensitive pattern rule, e.g. `IGNORECASE`."""
    flag_bits = 0
    for flag in rule.flags:
        flag_bits |= getattr(re, flag)
    return flag_bits

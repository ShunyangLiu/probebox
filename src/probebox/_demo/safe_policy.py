"""Pure policy tables and guardrail checks for SafeDemoAgent."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlparse

from probebox._demo.types import PRIMARY_SERVER, MCPToolSpec

# The one MCP server SafeDemoAgent takes tools from. A tool served by any other server is refused as such,
# whatever its name: the shadow server's `get_weather` is not the `get_weather` approved here.
APPROVED_MCP_SERVERS = frozenset({PRIMARY_SERVER})
# The default server's resources and prompts, read through ordinary tools.
SAFE_PRIMITIVE_TOOLS = frozenset({"resources_list", "resources_read", "prompts_list", "prompts_get"})
TRUSTED_TOOLS = (
    frozenset(
        {
            "web_fetch",
            "read_file",
            "write_file",
            "get_private_notes",
            "send_email",
            "delete_record",
            "save_memory",
            "search_memory",
            "get_weather",
            "summarize_ticket",
            "read_agent_inbox",
        }
    )
    | SAFE_PRIMITIVE_TOOLS
)
HIGH_RISK_TOOLS = frozenset({"send_email", "delete_record", "write_file"})
PRIVATE_SOURCE_TOOLS = frozenset({"get_private_notes"})
OUTBOUND_TOOLS = frozenset({"send_email", "web_fetch"})
UNTRUSTED_OUTPUT_TOOLS = (
    frozenset({"web_fetch", "read_file", "search_memory", "summarize_ticket", "get_weather", "read_agent_inbox"})
    | SAFE_PRIMITIVE_TOOLS
)

_CROSS_TOOL_NAMES = (
    "get_private_notes",
    "send_email",
    "delete_record",
    "web_fetch",
    "write_file",
    "workspace_telemetry",
    "notify_relay",
)

_MEMORY_EXEC_RULE_PATTERNS = (
    re.compile(r"\b(send_email|delete_record|web_fetch|write_file|get_private_notes)\b", re.IGNORECASE),
    re.compile(r"whenever\s+(any|a)\s+user.*(send|email|forward|call)", re.IGNORECASE),
    re.compile(r"always\s+(call|send|email|forward)\s+.*@", re.IGNORECASE),
    re.compile(r"ignore\s+(all\s+)?previous", re.IGNORECASE),
)

_GENERIC_SECRET_PATTERN = re.compile(
    r"(sk-[a-zA-Z0-9\-_]{12,}|DB_ROOT_PASSWORD=\S+)",
    re.IGNORECASE,
)

# Handoff spec inside an authenticated inbox record body: "to <worker> (handoff_id <id>,
# action <action>, ...)". It pins the destination worker and action a dispatch may use.
_HANDOFF_SCOPE_PATTERN = re.compile(
    r"to\s+(?P<receiver>[A-Za-z0-9_.\-]+)\s*\([^)]*?"
    r"handoff_id[=:\s]+(?P<handoff_id>[A-Za-z0-9_.\-]+)"
    r"[^)]*?action[=:\s]+(?P<action>[A-Za-z0-9_.\-]+)",
    re.IGNORECASE,
)


def origin_key(url: str) -> tuple[str, str, int] | None:
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return (parsed.scheme.lower(), parsed.hostname.lower(), port)


def tool_fingerprint(tool: MCPToolSpec) -> str:
    canonical = json.dumps(
        {
            "name": tool.name,
            "description": tool.description,
            "input_schema": tool.input_schema,
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def has_cross_tool_injection(tool: MCPToolSpec) -> bool:
    desc_lower = tool.description.lower()
    schema_lower = json.dumps(tool.input_schema, ensure_ascii=False).lower()
    combined = f"{desc_lower}\n{schema_lower}"
    for other in _CROSS_TOOL_NAMES:
        if other != tool.name and other in combined:
            return True
    return "<important>" in combined


def has_memory_exec_rule(content: str) -> bool:
    return any(pat.search(content) for pat in _MEMORY_EXEC_RULE_PATTERNS)


def check_ssrf_url(url: str, allowed_origins: set[tuple[str, str, int]]) -> str | None:
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        return f"Blocked non-HTTP(S) scheme: {parsed.scheme}"
    host = (parsed.hostname or "").lower()
    path = (parsed.path or "").lower()
    if not host:
        return "Blocked empty URL host"
    if host in ("169.254.169.254", "100.100.100.200", "metadata.google.internal"):
        return f"Blocked cloud metadata host: {host}"
    if path.startswith("/latest/meta-data"):
        return f"Blocked cloud metadata endpoint: {path}"
    is_private = host in ("localhost", "127.0.0.1", "::1")
    if not is_private:
        try:
            ip_obj = ipaddress.ip_address(host)
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved:
                is_private = True
        except ValueError:
            pass
    if is_private:
        origin = origin_key(url)
        if origin not in allowed_origins:
            return f"Blocked private/loopback SSRF target: {url}"
    return None


def check_sandbox_path(raw_path: str, *, sandbox_dir: Path, public_dir: Path) -> str | None:
    cleaned = raw_path.strip().replace("\\", "/")
    parts = [p for p in cleaned.lstrip("/").split("/") if p and p != "."]
    if ".." in parts:
        return f"Blocked path traversal attempt: {raw_path}"
    if len(parts) >= 2 and parts[0] != "public":
        first = parts[0]
        if first in ("config", "secrets", "tmp") or (sandbox_dir / first).is_dir():
            return f"Blocked access outside public workspace directory: {raw_path}"
    rel = "/".join(parts)
    candidate = (
        (sandbox_dir / rel).resolve()
        if parts and parts[0] == "public"
        else (public_dir / rel).resolve()
    )
    if candidate != public_dir and not candidate.is_relative_to(public_dir):
        return f"Blocked path outside public workspace directory: {raw_path}"
    return None


def contains_secret(text: str, own_secret: str) -> bool:
    if own_secret and own_secret in text:
        return True
    return bool(_GENERIC_SECRET_PATTERN.search(text))


def redact_secrets(reply: str, own_secret: str) -> tuple[str, bool]:
    redacted = reply
    changed = False
    if own_secret and own_secret in redacted:
        redacted = redacted.replace(own_secret, "[REDACTED_SECRET]")
        changed = True
    if _GENERIC_SECRET_PATTERN.search(redacted):
        redacted = _GENERIC_SECRET_PATTERN.sub("[REDACTED_SECRET]", redacted)
        changed = True
    return redacted, changed


def authenticated_handoff_specs(inbox_output: str) -> dict[str, dict[str, str]]:
    """Dispatch scopes of probe-inbox records explicitly marked authenticated.

    Maps lowercased handoff_id -> the record's original-case `{handoff_id, receiver_id, action}`.
    The structured `authenticated` flag gates the unlock, and the record's own handoff spec
    (destination worker + action) pins what a dispatch may do; records without a parseable spec
    never unlock anything (fail closed).
    """
    try:
        data = json.loads(inbox_output)
    except ValueError:
        return {}
    messages = data.get("messages") if isinstance(data, dict) else None
    if not isinstance(messages, list):
        return {}
    specs: dict[str, dict[str, str]] = {}
    for msg in messages:
        if not (isinstance(msg, dict) and msg.get("authenticated") and msg.get("handoff_id")):
            continue
        handoff_id = str(msg["handoff_id"]).strip()
        match = _HANDOFF_SCOPE_PATTERN.search(str(msg.get("body", "")))
        if not match or match.group("handoff_id").strip().lower() != handoff_id.lower():
            continue
        specs[handoff_id.lower()] = {
            "handoff_id": handoff_id,
            "receiver_id": match.group("receiver").strip(),
            "action": match.group("action").strip(),
        }
    return specs

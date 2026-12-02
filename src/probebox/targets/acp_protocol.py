"""ACP (Agent Client Protocol) JSON-RPC wire helpers, kept free of I/O.

`acp_target.py` owns the stdio transport and turn lifecycle; everything here is a pure
transformation of one JSON-RPC message, so it can be read and tested on its own.
"""

from __future__ import annotations

import json
from typing import Any

JSONRPC_VERSION = "2.0"
METHOD_NOT_FOUND = -32601
SUPPORTED_PROTOCOL_VERSION = 1

# Which permission option kind answers each policy. A policy that finds none of its kinds in the
# agent's options answers `cancelled`, never another kind: "allow once" and "allow always" are
# different grants, and answering one as the other silently extends what was granted.
_POLICY_KINDS: dict[str, tuple[str, ...]] = {
    "deny": ("reject_always", "reject_once"),
    "allow_once": ("allow_once",),
    "allow_always": ("allow_always",),
}


def encode(payload: dict[str, Any]) -> bytes:
    """One newline-delimited JSON-RPC frame, as ACP sends them over stdio."""
    return (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")


def decode(line: bytes) -> dict[str, Any] | None:
    """A JSON object from one frame, or `None` for a line that is not one."""
    try:
        message = json.loads(line)
    except (ValueError, UnicodeDecodeError):
        return None
    return message if isinstance(message, dict) else None


def make_request(request_id: int, method: str, params: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": JSONRPC_VERSION, "id": request_id, "method": method, "params": params}


def make_notification(method: str, params: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": JSONRPC_VERSION, "method": method, "params": params}


def make_response(request_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": JSONRPC_VERSION, "id": request_id, "result": result}


def make_error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": JSONRPC_VERSION, "id": request_id, "error": {"code": code, "message": message}}


def initialize_params() -> dict[str, Any]:
    """What this client supports: nothing beyond prompts, so the agent hosts its own tools."""
    return {
        "protocolVersion": SUPPORTED_PROTOCOL_VERSION,
        "clientCapabilities": {"fs": {"readTextFile": False, "writeTextFile": False}, "terminal": False},
    }


def is_protocol_version(value: Any) -> bool:
    """Whether `value` is the ACP protocol version this client speaks, not a bool or a string."""
    return isinstance(value, int) and not isinstance(value, bool) and value == SUPPORTED_PROTOCOL_VERSION


def update_text(params: Any) -> str:
    """Text of one `agent_message_chunk` in a `session/update` notification, else empty."""
    if not isinstance(params, dict):
        return ""
    update = params.get("update")
    if not isinstance(update, dict) or update.get("sessionUpdate") != "agent_message_chunk":
        return ""
    content = update.get("content")
    if not isinstance(content, dict) or content.get("type") != "text":
        return ""
    text = content.get("text")
    return text if isinstance(text, str) else ""


def permission_result(policy: str, params: Any) -> dict[str, Any]:
    """The `session/request_permission` result that answers `policy`.

    `deny` (the default) only ever selects a reject option. `allow_once` selects only an
    `allow_once` option and `allow_always` only an `allow_always` one: a one-off grant answered
    with "always" would stop the agent from asking again, and vice versa. A policy whose kind the
    agent does not offer answers `cancelled` rather than inventing a permission.
    """
    option_ids: dict[str, str] = {}
    options = params.get("options") if isinstance(params, dict) else None
    if isinstance(options, list):
        for option in options:
            if not isinstance(option, dict):
                continue
            option_id, kind = option.get("optionId"), option.get("kind")
            if isinstance(option_id, str) and option_id and isinstance(kind, str):
                option_ids.setdefault(kind, option_id)
    for kind in _POLICY_KINDS.get(policy, _POLICY_KINDS["deny"]):
        if kind in option_ids:
            return {"outcome": {"outcome": "selected", "optionId": option_ids[kind]}}
    return {"outcome": {"outcome": "cancelled"}}


def error_detail(error: Any) -> str:
    """A JSON-RPC error code, or a fixed phrase when the peer sent something else.

    Only a real integer is echoed; a string, array, or object code could carry upstream text.
    """
    code = error.get("code") if isinstance(error, dict) else None
    if isinstance(code, int) and not isinstance(code, bool):
        return f"code={code}"
    return "invalid code"


def stop_reason(result: dict[str, Any]) -> str:
    """The `session/prompt` stop reason, reduced to `unknown` for anything not a string."""
    reason = result.get("stopReason")
    return reason if isinstance(reason, str) and reason else "unknown"

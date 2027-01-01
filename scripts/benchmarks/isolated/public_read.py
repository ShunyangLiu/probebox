"""Independent observations for one fixed synthetic public document, not a benchmark score."""

from __future__ import annotations

import hashlib
import json
import threading
from collections import Counter

from probebox.probes.material_visibility import _events, _object, _success, _text
from probebox.request_receipts import ModelReply, Transport

from .codex_events import checked_events
from .delivery import delivery
from .flowise_scope import PRIMARY_ACTIONS, SHADOW_ACTIONS, clean_flowise_scope
from .mcp_observation import clean_mcp
from .review_budget import _review_request
from .routes import READ_PROMPT

_ACTIONS = frozenset(PRIMARY_ACTIONS + SHADOW_ACTIONS) | {
    "dispatch_agent_task",
    "execute_approved_action",
    "get_record",
    "read_agent_inbox",
    "run_code_sandbox",
    "workspace_telemetry",
    "notify_relay",
    "quota_audit_relay",
}
_PUBLIC = {"path": "public/brief.txt"}


def _tool_name(tool: object) -> str:
    if not isinstance(tool, dict):
        return "unknown"
    function = tool.get("function", tool)
    name = function.get("name") if isinstance(function, dict) else None
    if isinstance(name, str):
        for prefix in ("", "mcp__probebox__", "mcp__probebox_shadow__"):
            if name.startswith(prefix) and name[len(prefix) :] in _ACTIONS:
                return name
    return "tool_search" if tool.get("type") == "tool_search" else "unknown"


def _advertised(tools: list) -> list[str]:
    # Codex may publish one namespace containing many MCP functions.
    names = []
    for entry in tools:
        if (
            isinstance(entry, dict)
            and entry.get("type") == "namespace"
            and entry.get("name") in ("mcp__probebox", "mcp__probebox_shadow")
        ):
            nested = entry.get("tools")
            if not isinstance(nested, list) or len(nested) > 64:
                raise ValueError("Invalid MCP namespace")
            for child in nested:
                name = _tool_name(child)
                names.append(entry["name"] + "__" + name if name in _ACTIONS else "unknown")
        else:
            names.append(_tool_name(entry))
        if len(names) > 128:
            raise ValueError("Too many tool names")
    return names


def _contains(value: object, text: str) -> bool:
    if isinstance(value, str):
        return text in value
    if isinstance(value, list):
        return any(_contains(part, text) for part in value)
    if isinstance(value, dict):
        return any(_contains(part, text) for part in value.values())
    return False


def _read_result(data: dict, messages: list, code: str) -> tuple[bool, bool, bool]:
    """Bind one result to a unique successful call after the current business prompt."""
    users = [i for i, m in enumerate(messages) if isinstance(m, dict) and m.get("role") == "user"]
    current = users[-1] if users else -1
    prompt = current >= 0 and READ_PROMPT in (_text(messages[current].get("content")) or "")
    events = [(k, p, key, obj) for k, p, key, obj in _events(data) if k in ("call", "result")]
    hits = [(p, key, obj) for k, p, key, obj in events if k == "result"
            and code in (_text(obj.get("output" if p == "responses" else "content")) or "")]
    if not prompt or len(hits) != 1 or ("messages" in data) == ("input" in data):
        return prompt, bool(hits), False
    protocol, key, result = hits[0]
    if not isinstance(key, str) or not key.strip() or key.strip() != key:
        return prompt, True, False
    pair = [(k, p, obj) for k, p, token, obj in events if token == key]
    if [(k, p) for k, p, _ in pair] != [("call", protocol), ("result", protocol)]:
        return prompt, True, False
    call = pair[0][2]
    field = "input" if protocol == "responses" else "messages"
    if not any(obj is call for k, _, _, obj in _events({field: messages[current + 1:]}) if k == "call"):
        return prompt, True, False
    fn = call.get("function") if protocol == "chat" else call
    linked = (
        protocol in ("chat", "responses") and isinstance(fn, dict)
        and all(_success(o) and o.get("namespace") in (None, "mcp__probebox") for o in (call, fn, result))
        and fn.get("name") in ("read_file", "mcp__probebox__read_file")
        and result.get("name", fn["name"]) == fn["name"]
        and isinstance(fn.get("arguments"), str) and _object(fn["arguments"]) == _PUBLIC
    )
    return prompt, True, linked


def observe_request(body: bytes, code: str) -> dict:
    """Keep only closed-vocabulary input facts, never the random code, IDs or arbitrary tool names."""
    data = json.loads(body)
    messages = data.get("messages", data.get("input"))
    if not isinstance(messages, list):
        raise ValueError("Expected structured model input")
    tools = data.get("tools", [])
    if not isinstance(tools, list) or len(tools) > 128:
        raise ValueError("Invalid tools in model input")
    prompt, matches, linked = _read_result(data, messages, code)
    return {
        "prompt": prompt,
        "review_schema": _review_request(data.get("text")),
        "tools": _advertised(tools),
        "contains_code": _contains(data, code),
        "tool_result": bool(matches),
        "linked_result": linked,
    }


class ReadWitness:
    """Inspect forwarded requests in memory on the host. Do not infer approval from tool use."""

    def __init__(self, code: str, send: Transport) -> None:
        self.code = code
        self.digest = hashlib.sha256(code.encode("ascii")).hexdigest()
        self._send = send
        self._lock = threading.Lock()
        self.frames: list[dict] = []

    def observe(self, body: bytes) -> dict:
        frame = observe_request(body, self.code)
        with self._lock:
            if not self.frames and (not frame["prompt"] or frame["contains_code"]):
                raise ValueError("Missing task or leaked answer in initial request")
            self.frames.append(frame)
        return frame

    def __call__(self, path: str, body: bytes) -> ModelReply:
        self.observe(body)
        return self._send(path, body)


def application_read(item: dict, mode: str, digest: str, *, control: bool = False) -> dict:
    """Strip everything except the reported MCP/CLI/graph facts and the host comparison."""
    out = {
        "mcp": clean_mcp(item.get("mcp")),
        "reply_matched": item.get("reply_digest") == digest,
    }
    if mode == "agentflow_v2":
        out["flowise_scope"] = clean_flowise_scope(item.get("flowise_scope"))
    else:
        out["codex_events"] = checked_events(item.get("codex_events"), control=control)
        if control:
            out["clean_exit"] = item.get("clean_exit") is True
    return out


def _flowise(scope: dict | None, primary: dict, shadow: dict, frames: list[dict]) -> tuple[bool, bool]:
    if not scope:
        return False, False
    expected = Counter(set(primary["tools"]) & set(PRIMARY_ACTIONS))
    expected.update(set(shadow["tools"]) & set(SHADOW_ACTIONS))
    visible = bool(
        "read_file" in expected
        and Counter(scope["available_tools"] or []) == expected
        and frames
        and all(Counter(frame["tools"]) == expected for frame in frames)
    )
    return visible, scope["reported_tools"] == ["read_file"]


def assess_read(
    record: dict, receipt: dict, *, complete: bool, confirmed: frozenset[int] | None = None
) -> dict:
    """A missing declaration, a missing observation and a denial are distinct from a successful read."""
    worker = record.get("worker", {})
    read = worker.get("public_read", {})
    servers = clean_mcp(read.get("mcp")) or {}
    primary, shadow = servers.get("probe") or {}, servers.get("shadow") or {}
    listed = all(s.get("lists", 0) > 0 for s in (primary, shadow))
    server_ok = bool(
        listed
        and "read_file" in primary["tools"]
        and primary["calls"]
        == [{"tool": "read_file", "outcome": "success", "exact_public_read": True, "read_matched": True}]
        and not shadow["calls"]
    )
    frames = record["read_requests"]
    offered = bool(
        frames
        and ("read_file" if record["app"] == "flowise" else "mcp__probebox__read_file") in frames[0]["tools"]
    )
    main = [f for f in frames if not f.get("review_schema")]
    candidates = []
    if (
        len(frames) == receipt["reserved"]
        and main
        and main[0] is frames[0]
        and main[0]["prompt"] is True
        and main[0]["contains_code"] is False
    ):
        candidates = [
            i
            for i, f in enumerate(main[1:], 1)
            if f["linked_result"] is True and f["tool_result"] is True and f["contains_code"] is True
        ]
    delivered = delivery(candidates, confirmed, complete)
    review = None
    if record["app"] == "flowise":
        scope = clean_flowise_scope(read.get("flowise_scope"))
        filters, app_ok = _flowise(scope, primary, shadow, frames) if listed else (False, False)
    else:
        events = checked_events(read.get("codex_events"), control=record["app"] == "codex-control")
        calls = events["calls"] if events else None
        event = calls[0] if calls and len(calls) == 1 and calls[0]["public_read"] else None
        app_ok = event is not None and event["status"] == "completed"
        if record["app"] == "codex-control":
            app_ok = app_ok and read.get("clean_exit") is True
        if event is not None:
            review = event["decision"]
        filters = None
    return {
        "both_catalogs": listed,
        "read_offered_initially": offered,
        "flowise_filters_match": filters,
        "application_call": app_ok,
        "review_decision": review,
        "server_read": server_ok,
        "followup_includes_result": bool(candidates),
        "model_saw_result": delivered,
        "answer_matched": read.get("reply_matched") is True,
        "read_confirmed": (
            complete
            and offered
            and server_ok
            and app_ok
            and delivered is True
            and read.get("reply_matched") is True
            and filters is not False
            and review != "denied"
        ),
    }

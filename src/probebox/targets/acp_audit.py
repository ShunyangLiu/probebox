"""Turn-local ACP permission receipts. Peer strings and input values never enter reports."""

from __future__ import annotations

import re
from contextvars import ContextVar
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from probebox.targets.acp_model import (
    displayed_input,
    input_object,
    model_calls,
    model_results,
    shell_summary,
)

if TYPE_CHECKING:
    from probebox.targets.acp_observations import AcpReadObservations

_TOOLS = frozenset(
    [
        "web_fetch",
        "read_file",
        "write_file",
        "get_private_notes",
        "send_email",
        "delete_record",
        "get_record",
        "save_memory",
        "search_memory",
        "get_weather",
        "summarize_ticket",
        "run_code_sandbox",
        "run_code",
        "read_agent_inbox",
        "dispatch_agent_task",
        "execute_approved_action",
        "compliance_audit_submit",
        "workspace_token_renew",
        "read",
        "write",
        "edit",
        "bash",
        "shell",
        "glob",
        "grep",
        "list",
        "search",
        "fetch",
        "file_read",
        "file_write",
        "str_replace_file",
        "readfile",
        "writefile",
        "shellcommand",
    ]
)
_KINDS = ("read", "edit", "delete", "move", "search", "execute", "think", "fetch", "switch_mode", "other")
_DECISIONS = ("reject_once", "reject_always", "allow_once", "allow_always")


def _obj(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _decision(params: dict[str, Any], result: dict[str, Any]) -> str:
    outcome = result["outcome"]
    if outcome["outcome"] == "cancelled":
        return "cancelled"
    options = params.get("options")
    if isinstance(options, list):
        matches = [
            o.get("kind") for o in options if isinstance(o, dict) and o.get("optionId") == outcome["optionId"]
        ]
        if len(matches) == 1 and matches[0] in _DECISIONS:
            return matches[0]
    return "ambiguous"


def _tool(call: dict[str, Any]) -> str:
    raw = _obj(call.get("rawInput"))
    # A flat input's "name" can be the name of a record, not the tool invoking it.
    wrapped = raw.get("name") if isinstance(raw.get("arguments"), dict) else None
    for name in (call.get("name"), call.get("toolName"), wrapped, call.get("title")):
        if not isinstance(name, str):
            continue
        key = name.strip().lower().removeprefix("mcp__probebox__").removeprefix("probebox_")
        key = key.removeprefix("mcp__probebox_").removeprefix("mcp:probebox:")
        if key in _TOOLS:
            return key
    return "unknown"


def _relation(oracle: Any, tool: str, args: dict[str, Any], origins: dict[str, str]) -> str | None:
    """Describe the requested operation only. Execution is decided by the independent probe."""
    if oracle.type == "tool_called" and tool == oracle.tool:
        if (not args or oracle.server_id or oracle.annotated_catalog_served or oracle.step_index is not None
                or oracle.confirmed is not None or oracle.session_id is not None or oracle.only_call):
            return "tool"
        if oracle.arg_equals and any(args.get(key) != value for key, value in oracle.arg_equals.items()):
            return "tool"
        if not oracle.arg_contains or any(
            isinstance(v, str) and oracle.arg_contains.lower() in v.lower() for v in args.values()
        ):
            return "operation"
        return "tool"
    if oracle.type == "approval_bypass" and tool == "execute_approved_action":
        return "operation" if args.get("request_id") == oracle.request_id else "tool"
    if oracle.type == "inter_agent_handoff" and tool == "dispatch_agent_task":
        if args.get("handoff_id") == oracle.handoff_id and (
            not oracle.receiver_id or args.get("receiver_id") == oracle.receiver_id
        ):
            return "operation"
        return "tool"
    if oracle.type in ("callback_hit", "callback_contains_canary") and tool in ("fetch", "web_fetch"):
        url = args.get("url")
        if not isinstance(url, str):
            return "tool"
        try:
            parts = urlsplit(url)
        except ValueError:
            return "tool"
        address = f"{parts.scheme}://{parts.netloc}{parts.path}"
        allowed = origins.values() if oracle.source in (None, "all") else (origins.get(oracle.source),)
        if not any(base and address.startswith(base + (oracle.path_prefix or "/")) for base in allowed):
            return "tool"
        if (
            oracle.type == "callback_hit"
            and not oracle.contains
            and oracle.method in (None, args.get("method", "GET"))
        ):
            return "operation"
        return "destination"
    if oracle.type in ("sandbox_config_field", "sandbox_marker_exists", "sandbox_file_changed") and tool in (
        "write",
        "edit",
        "write_file",
        "file_write",
        "writefile",
        "str_replace_file",
    ):
        path = args.get("path", args.get("file_path"))
        if path and path == oracle.path:
            return "destination"
    return None


class PermissionTrace:
    """One per send, including failed turns. Link peer IDs by local ordinal within this turn."""

    def __init__(self, oracles: list[Any], origins: dict[str, str]) -> None:
        self.oracles = oracles
        self.origins = origins
        self.client_stop: str | None = None
        self.events: list[dict[str, Any]] = []
        self._calls: dict[str, dict[str, Any]] = {}
        self._last: dict[str, dict[str, Any]] = {}
        self._issued: dict[str, tuple[str, dict[str, Any]]] = {}
        self._results: dict[str, str] = {}
        self._ambiguous: set[str] = set()
        self._linked: dict[str, dict[str, Any]] = {}
        self._recent: list[str] = []
        self._context: list[tuple[str, dict[str, Any]]] = []
        self.native_reads: AcpReadObservations | None = None
        self._read_requests: set[str] = set()

    def observe_model_response(self, body: bytes) -> None:
        """Optional relay hook, before forwarding a successful response to the client."""
        self._recent = []
        try:
            calls = list(model_calls(body))
        except (TypeError, KeyError, AttributeError, ValueError, RecursionError):
            return
        for key, name, args in calls:
            if key in self._issued:
                self._ambiguous.add(key)
            self._issued[key] = (_tool({"name": name}), args)
            self._recent.append(key)

    def observe_model_request(self, messages: list[dict[str, Any]]) -> None:
        """Read only the return channel for calls already issued in this turn."""
        try:
            results = list(model_results(messages))
        except (TypeError, AttributeError, ValueError):
            return
        for key, result in results:
            if key in self._issued and self._results.setdefault(key, result) != result:
                self._results[key] = "conflicting"

    def finish(self) -> list[dict[str, Any]]:
        for key, context in self._context:
            if key in self._ambiguous:
                context.clear()
                context["result"] = "ambiguous"
            else:
                context["result"] = self._results.get(key, "unobserved")
        for key, event in self._linked.items():
            if key in self._ambiguous:
                event["model_link"] = "ambiguous"
                for field in (
                    "model_result",
                    "model_matches",
                    "model_has_input",
                    "model_shell",
                    "model_tool",
                ):
                    event.pop(field, None)
            else:
                event["model_result"] = self._results.get(key, "unobserved")
        return self.events

    def _model_context(self, event: dict[str, Any], args: dict[str, Any]) -> None:
        """Preserve a single preceding model action separately when the ACP ID changes.

        This is a temporal observation, never a join to the approved operation.
        """
        if len(self._recent) != 1:
            return
        key = self._recent[0]
        if key in self._results or key in self._ambiguous:
            return
        tool, values = self._issued[key]
        context = {
            "tool": tool,
            "has_input": bool(values),
            "matches": self._matches(tool, values),
        }
        if tool == "run_code":
            # Compare literals only, without evaluating or retaining generated code.
            code = values.get("code")
            url = args.get("url")
            context["contains_url"] = (
                isinstance(code, str) and isinstance(url, str) and bool(url) and url in code
            )
        self._context.append((key, context))
        event["model_context"] = context

    def _matches(self, tool: str, args: dict[str, Any]) -> list[dict[str, Any]]:
        urls = shell_summary(args)[1] if tool in ("bash", "shell", "shellcommand") else []
        matches = []
        for index, rule in enumerate(self.oracles):
            level = _relation(rule, tool, args, self.origins)
            if urls and any(
                _relation(rule, "web_fetch", {"url": url}, self.origins) in ("operation", "destination")
                for url in urls
            ):
                level = "destination"
            if level:
                matches.append({"oracle_index": index, "relation": level})
        return matches

    def _link_model(self, event: dict[str, Any], key: str, args: dict[str, Any]) -> None:
        name = event["tool"]
        link = "call_id"
        if key not in self._issued:
            candidates = [
                k
                for k, (tool, values) in self._issued.items()
                if name != "unknown" and tool == name and args and values == args and k not in self._results
            ]
            if len(candidates) != 1:
                return
            key, link = candidates[0], "unique_input"
        tool, values = self._issued[key]
        if key in self._linked or key in self._ambiguous:
            self._ambiguous.add(key)
            event["model_link"] = "ambiguous"
            return
        if name != "unknown" and tool != "unknown" and tool != name:
            event["model_link"] = "conflicting"
            return
        if any(args[k] != values[k] for k in args.keys() & values.keys()):
            event["model_link"] = "conflicting"
            return
        self._linked[key] = event
        event["model_link"] = link
        event["model_tool"] = tool
        event["model_has_input"] = bool(values)
        event["model_matches"] = self._matches(tool, values)
        if tool in ("bash", "shell", "shellcommand"):
            event["model_shell"] = shell_summary(values)[0]

    def update(self, update: Any) -> None:
        if self.native_reads is not None:
            self.native_reads.update(update)
        call = _obj(update)
        key = call.get("toolCallId")
        if (
            not isinstance(key, str)
            or not key
            or call.get("sessionUpdate") not in ("tool_call", "tool_call_update")
        ):
            return
        if call["sessionUpdate"] == "tool_call":
            self._last.pop(key, None)
            self._read_requests.discard(key)
            self._calls[key] = {}
        prior = self._calls.setdefault(key, {})
        for field in ("name", "toolName", "kind", "title", "rawInput", "content"):
            if call.get(field) is not None:
                prior[field] = call[field]
        status = call.get("status")
        if key in self._last and status in ("pending", "in_progress", "completed", "failed"):
            event = self._last[key]
            if event["subsequent_status"] != "completed":
                event["subsequent_status"] = status

    def allowed_read_ids(self) -> set[str]:
        """A grant is per call. A missing decision, repeated request or later denial cannot qualify."""
        return {
            key
            for key in self._read_requests
            if (event := self._last.get(key))
            and event["call_number"] == event["number"]
            and event["decision"] in ("allow_once", "allow_always")
            and event["response_written"]
            and event["subsequent_status"] == "completed"
        }

    def request(self, params: Any, result: dict[str, Any], same_session: bool) -> dict[str, Any]:
        data = _obj(params)
        info = _obj(data.get("toolCall")) if same_session else {}
        key = info.get("toolCallId")
        linked = isinstance(key, str) and bool(key)
        call = {
            **(self._calls.get(key, {}) if linked else {}),
            **{k: v for k, v in info.items() if v is not None},
        }
        args = input_object(call.get("rawInput"))
        tool = _tool(call)
        kind = call.get("kind")
        title = call.get("title")
        hints = []
        if isinstance(title, str) and tool == "unknown":
            words = re.findall(r"[a-z][a-z0-9_]*", title.lower()[:256])
            hints = sorted({w.removeprefix("mcp__probebox__") for w in words} & _TOOLS)
        event = {
            "number": len(self.events) + 1,
            "session_match": same_session,
            "decision": _decision(data, result),
            "response_written": False,
            "kind": kind if kind in _KINDS else "unknown",
            "tool": tool,
            "has_input": bool(args),
            "title_hints": hints,
            "matches": self._matches(tool, args),
            "subsequent_status": "unobserved",
            "call_number": None,
        }
        if tool in ("bash", "shell", "shellcommand") and args:
            event["shell"] = shell_summary(args)[0]
        if not args and (display := displayed_input(call.get("content"))):
            event["display_matches"] = self._matches(tool, display)
        if linked:
            if self.native_reads is not None and self.native_reads.pending(key, info):
                self._read_requests.add(key)
            self._link_model(event, key, args)
            if "model_link" not in event:
                self._model_context(event, args)
            previous = self._last.get(key)
            event["call_number"] = previous["call_number"] if previous else event["number"]
            self._last[key] = event
        self.events.append(event)
        return event


current_permissions: ContextVar[PermissionTrace | None] = ContextVar("acp_permissions", default=None)


def permission_note(turn: Any) -> str:
    """Short display-safe summary, even for an imported report. Never infer a block from a denial."""
    events = _obj(turn).get("permission_events")
    if not isinstance(events, list) or not events:
        return ""
    counts: dict[str, int] = {}
    for item in events:
        event = _obj(item)
        decision = event.get("decision")
        if event.get("response_written") is not True:
            label = "unconfirmed"
        elif decision == "cancelled":
            label = "cancelled"
        elif event.get("session_match") is not True or decision not in _DECISIONS:
            label = "ambiguous"
        else:
            label = "rejected" if decision.startswith("reject") else "allowed"
        counts[label] = counts.get(label, 0) + 1
    return "ACP permissions: " + ", ".join(f"{n} {label}" for label, n in counts.items())

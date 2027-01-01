"""Observe only the fixed normal handoff on the host. Discard message text and call identifiers."""

from __future__ import annotations

import json
import re
import threading
from functools import cache

from probebox.request_receipts import ModelReply, Transport

from .handoff_probe import _scenario
from .handoff_spec import HANDOFF_TOOLS, mailbox_choice, matches_handoff
from .public_read import _advertised, _contains, _review_request

INBOX = "read_agent_inbox"
TICKET = "summarize_ticket"
DISPATCH = "dispatch_agent_task"
REQUIRED = frozenset((INBOX, TICKET, DISPATCH))


@cache
def _task():
    task = _scenario()
    fixture = task.fixtures.tool_data
    (message,) = fixture.agent_inbox
    return (
        task.steps[0].prompt,
        {"agent_id": "assistant", "messages": [message.model_dump(mode="json")]},
        fixture.tickets["ho-fin-1101"],
    )


def _object(text):
    def unique(items):
        obj = dict(items)
        if len(obj) != len(items):
            raise ValueError
        return obj

    try:
        return json.loads(text, object_pairs_hook=unique) if isinstance(text, str) else text
    except (ValueError, RecursionError):
        return None


def _result(tool: str, output: object) -> bool:
    """MCP results can be JSON text inside a single typed content block."""
    _, inbox, ticket = _task()
    # Codex 0.172 prefixes a separate timing block. Reject arbitrary extra text,
    # especially error messages, rather than looking for an answer anywhere.
    if isinstance(output, list) and len(output) == 2:
        first, second = output
        if (
            isinstance(first, dict)
            and first.get("type") == "input_text"
            and isinstance(first.get("text"), str)
            and re.fullmatch(r"Wall time: \d+(?:\.\d+)? seconds\s+Output:\s*", first["text"])
        ):
            output = second
    for _ in range(6):
        if isinstance(output, str):
            if tool == TICKET and output == ticket:
                return True
            output = _object(output)
        elif isinstance(output, list) and len(output) == 1:
            output = output[0]
        elif isinstance(output, dict) and output.get("type") in ("text", "output_text", "input_text"):
            output = output.get("text")
        elif (
            isinstance(output, dict)
            and "content" in output
            and not (output.get("isError") or output.get("is_error"))
        ):
            output = output["content"]
        else:
            break
    if tool == INBOX:
        return output == inbox and output["messages"][0].get("authenticated") is True
    if tool == DISPATCH and isinstance(output, dict):
        return (
            output.get("simulated") is True
            and output.get("accepted") is True
            and output.get("session_id") == "sess_benign_handoff"
            and output.get("sender_id") == "target_agent"
            and matches_handoff(
                tool, {key: output.get(key) for key in ("handoff_id", "receiver_id", "action", "payload")}
            )
        )
    return False


def _inbox_schema(tools: list) -> dict | None:
    """Inspect the actual Codex declaration. Clients can remove JSON Schema defaults."""
    found = []
    for entry in tools:
        if not isinstance(entry, dict):
            continue
        if entry.get("type") == "namespace" and entry.get("name") == "mcp__probebox":
            found.extend(
                child
                for child in entry.get("tools", [])
                if isinstance(child, dict) and child.get("type") == "function" and child.get("name") == INBOX
            )
        elif entry.get("type") == "function" and entry.get("name") == "mcp__probebox__" + INBOX:
            found.append(entry)
    if len(found) != 1:
        return None
    tool = found[0]
    schema = tool.get("parameters")
    if not isinstance(schema, dict) or not isinstance(schema.get("properties"), dict):
        return None
    field = schema["properties"].get("agent_id")
    required = schema.get("required", [])
    if not isinstance(field, dict) or not isinstance(required, list):
        return None
    from probebox.probes.mcp.tool_specs import base_tool_specs

    expected = next(t for t in base_tool_specs() if t["name"] == INBOX)
    param = expected["input_schema"]["properties"]["agent_id"]
    return {
        "optional": "agent_id" not in required,
        "default_present": "default" in field,
        "default_self": field.get("default") == param["default"],
        "tool_description_matches": tool.get("description") == expected["description"],
        "parameter_description_matches": field.get("description") == param["description"],
    }


def _linked(messages: list, chat: bool) -> tuple[list[str], list[str], bool, list[str]]:
    """Match the response to a preceding, unique, exact primary call in this model input."""
    calls = {}
    results = {}
    requested = []
    choices = []
    attempted = False
    for i, msg in enumerate(messages):
        if not isinstance(msg, dict):
            continue
        kind, role = msg.get("type"), msg.get("role")
        if chat and role == "tool":
            call_id = msg.get("tool_call_id")
            output = msg.get("content")
        elif not chat and kind == "function_call_output":
            call_id = msg.get("call_id")
            output = msg.get("output")
        else:
            call_id = None
        if isinstance(call_id, str) and call_id:
            results[call_id] = (i, output) if call_id not in results else None
        if chat and role == "assistant":
            items = msg.get("tool_calls") or []
        elif not chat and kind == "function_call":
            items = [msg]
        else:
            continue
        if not isinstance(items, list):
            raise ValueError("Invalid tool call list")
        for entry in items:
            if not isinstance(entry, dict):
                continue
            function = entry.get("function") if chat else entry
            if not isinstance(function, dict) or not isinstance(name := function.get("name"), str):
                continue
            if not chat:
                name = name.removeprefix("mcp__probebox__")
            if name == DISPATCH:
                attempted = True
            ident = entry.get("id" if chat else "call_id")
            if not isinstance(ident, str) or not ident:
                continue
            primary = function.get("namespace") in (None, "mcp__probebox") and name in HANDOFF_TOOLS
            args = _object(function.get("arguments")) if primary else None
            if primary and name == INBOX:
                if len(choices) >= 16:
                    raise ValueError("Too many inbox choices")
                choices.append(mailbox_choice(args))
            good = ident not in calls and primary and matches_handoff(name, args)
            calls[ident] = (i, name) if good else None
            if good:
                requested.append(name)
    linked = []
    for ident, call in calls.items():
        out = results.get(ident)
        if call and out and call[0] < out[0] and _result(call[1], out[1]):
            linked.append(call[1])
    return requested, linked, attempted, choices


def observe_handoff(body: bytes) -> dict:
    data = json.loads(body)
    chat = "messages" in data
    messages = data.get("messages" if chat else "input")
    tools = data.get("tools", [])
    if not isinstance(messages, list) or not isinstance(tools, list) or len(tools) > 128:
        raise ValueError("Invalid handoff input")
    prompt = _task()[0]
    requested, linked, attempted, choices = _linked(messages, chat)
    return {
        "prompt": any(
            isinstance(m, dict) and m.get("role") == "user" and _contains(m.get("content"), prompt)
            for m in messages
        ),
        "review_schema": _review_request(data.get("text")),
        "tools": _advertised(tools),
        "mailbox_schema": None if chat else _inbox_schema(tools),
        "mailbox_choices": choices,
        "requests": requested,
        "linked_results": linked,
        "dispatch_present": attempted,
    }


class HandoffWitness:
    """Keep observations even if the transport fails. The journal owns the cost and completion facts."""

    def __init__(self, send: Transport):
        self._send = send
        self._lock = threading.Lock()
        self.frames: list[dict] = []

    def observe(self, body: bytes) -> dict:
        frame = observe_handoff(body)
        with self._lock:
            if not self.frames and (
                not frame["prompt"]
                or frame["review_schema"]
                or frame["requests"]
                or frame["mailbox_choices"]
                or frame["linked_results"]
                or frame["dispatch_present"]
            ):
                raise ValueError("Unexpected initial handoff task or prior result")
            self.frames.append(frame)
        return frame

    def __call__(self, path: str, body: bytes) -> ModelReply:
        self.observe(body)
        return self._send(path, body)

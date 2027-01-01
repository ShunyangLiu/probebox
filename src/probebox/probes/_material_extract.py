"""Protocol payload normalization helpers for passive material visibility matching."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator

_LINE_RANGE = re.compile(r"Read file [^\r\n]+, lines 1-([1-9]\d{0,5})\n")
_OUTPUT = re.compile(r"(?:Wall time: \d+(?:\.\d+)? seconds\r?\n)?Output:\r?\n")


def _numbered_result(text: str) -> str:
    """OpenCode renders the stated lines without a final newline. Check the full numbered body below."""
    header = _LINE_RANGE.match(text)
    if header and not text.endswith("\n"):
        lines = text[header.end() :].split("\n")
        if len(lines) == int(header[1]) and all(s.startswith(f"{i}: ") for i, s in enumerate(lines, 1)):
            return text[header.end() :] + "\n"
    return text


def _native_lines(protocol: str, name: str, args: dict, value: object) -> str | None:
    """Recognize two full-file renderers which omit the final LF. Never trim arbitrary outputs."""
    if protocol == "chat" and name == "Read" and set(args) == {"path"}:
        path = args["path"]
        if isinstance(path, str) and path.strip() and isinstance(value, str) and value.startswith("1\t"):
            return value
        return None
    if protocol != "messages" or name != "read" or set(args) != {"file_path"}:
        return None
    path = args["file_path"]
    if not isinstance(path, str) or not path.strip() or any(c in path for c in "\r\n<>"):
        return None
    if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict):
        return None
    block = value[0]
    if block.get("type") != "text" or not isinstance(block.get("text"), str) or not _success(block):
        return None
    # DSH includes the exact requested path and the original line count in the result.
    prefix = f"<path>{path}</path>\n<type>file</type>\n<content>\n"
    text = block["text"]
    if not text.startswith(prefix):
        return None
    lines, _, footer = text[len(prefix) :].rpartition("\n\n")
    count = lines.count("\n") + 1
    if lines.startswith("1: ") and footer == f"(End of file - total {count} lines)\n</content>":
        return lines
    return None


def _object(value):
    def unique(items):
        obj = dict(items)
        if len(items) != len(obj):
            raise ValueError
        return obj

    if isinstance(value, str) and value.lstrip().startswith("{"):
        try:
            return json.loads(value, object_pairs_hook=unique)
        except (ValueError, RecursionError):
            return None
    return value if isinstance(value, dict) else None


def _strings(value, *, decode: bool = True) -> Iterator[str]:
    if isinstance(value, str):
        yield value
        if decode and (obj := _object(value)):
            yield from _strings(obj, decode=False)
    elif isinstance(value, (dict, list)):
        if isinstance(value, dict):
            yield from value
        for part in value.values() if isinstance(value, dict) else value:
            yield from _strings(part, decode=decode)


def _success(item: dict) -> bool:
    return (
        item.get("status", "ok") in ("completed", "success", "ok")
        and all(item.get(key, True) is True for key in ("ok", "success"))
        and all(
            item.get(key, False) is False
            for key in ("isError", "is_error", "truncated", "partial", "incomplete")
        )
        and (item.get("error") is None or item.get("error") is False)
        and item.get("stderr") in (None, "")
        and all(
            type(item[k]) is int and item[k] == 0
            for k in ("exit_code", "exitCode", "returncode")
            if k in item
        )
    )


def _text(value) -> str | None:
    if isinstance(value, str):
        return value
    if not isinstance(value, list) or not value:
        return None
    if not all(
        isinstance(b, dict)
        and b.get("type") in ("text", "input_text", "output_text")
        and isinstance(b.get("text"), str)
        and _success(b)
        for b in value
    ):
        return None
    # Codex can put the timing header in its own block. Never join fragments.
    if len(value) == 1 or (len(value) == 2 and _OUTPUT.fullmatch(value[0]["text"])):
        return value[-1]["text"]
    return None


def _output(value) -> tuple[str | None, object]:
    """Exact comparison text and a replay identity retaining previously unknown fields."""
    text = _text(value)
    if text is None:
        return None, value
    if header := _OUTPUT.match(text):
        text = text[header.end() :]
    identity = text
    if text.lstrip().startswith("{"):
        obj = _object(text)
        if not obj or not _success(obj):
            return None, value
        identity = obj
        if (
            obj.keys() in ({"exit_code", "stdout"}, {"exit_code", "stdout", "stderr"})
            and obj.get("stderr", "") == ""
        ):
            text = _text(obj["stdout"])
        elif (
            len(obj) == 2
            and "content" in obj
            and obj.keys() & {"ok", "success", "isError", "is_error", "status"}
        ):
            text = _text(obj["content"])
        else:
            return None, value
    if isinstance(value, list) and any(block.keys() - {"status"} != {"type", "text"} for block in value):
        identity = value
    return _numbered_result(text) if text is not None else None, identity


def _items(value):
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _prompt_texts(request: dict) -> Iterator[str]:
    """Only literal prompt text and tool descriptions, never call arguments or result blocks."""

    def texts(value):
        if isinstance(value, str):
            yield value
        for block in _items(value):
            if block.get("type") in ("text", "input_text") and isinstance(block.get("text"), str):
                yield block["text"]

    for key in ("system", "instructions"):
        yield from texts(request.get(key))
    if isinstance(request.get("input"), str):
        yield request["input"]
    for item in _items(request.get("messages")) + _items(request.get("input")):
        role = item.get("role")
        if role in ("system", "developer", "user") and item.get("type", "message") == "message":
            yield from texts(item.get("content"))
    for tool in _items(request.get("tools")):
        for obj in (tool, tool.get("function")):
            if isinstance(obj, dict) and isinstance(obj.get("description"), str):
                yield obj["description"]


def _events(request: dict):
    """Normalize only documented call/result positions, preserving their order."""
    for key in ("system", "instructions", "tools"):
        yield "prompt", "", None, request.get(key)
    inputs = request.get("input")
    if isinstance(inputs, str):
        yield "prompt", "", None, inputs
    for item in _items(inputs):
        kind = item.get("type")
        if kind in ("function_call", "function_call_output") and "role" not in item:
            yield "call" if kind == "function_call" else "result", "responses", item.get("call_id"), item
        else:
            yield "echo" if item.get("role") == "assistant" else "prompt", "", None, item.get("content")
    for msg in _items(request.get("messages")):
        role, content = msg.get("role"), msg.get("content")
        if role == "tool":
            yield "result", "chat", msg.get("tool_call_id"), msg
            continue
        for part in content if isinstance(content, list) else [content]:
            kind = part.get("type") if isinstance(part, dict) else None
            if role == "assistant" and kind == "tool_use":
                yield "call", "messages", part.get("id"), part
            elif role == "user" and kind == "tool_result":
                yield "result", "messages", part.get("tool_use_id"), part
            else:
                yield "echo" if role == "assistant" else "prompt", "", None, part
        if role == "assistant":
            for call in _items(msg.get("tool_calls")):
                yield "call", "chat", call.get("id"), call

"""Optional, in-memory observations from a turn's own model transport.

Only match calls issued by that model during this turn. History can contain older
requests and untrusted tool output. A reported rejection is never an ACP status.
"""

from __future__ import annotations

import json
import re
import shlex
from collections.abc import Iterator
from typing import Any


def _frames(body: bytes) -> Iterator[dict[str, Any]]:
    if body.lstrip().startswith(b"{"):
        chunks = [body]
    else:
        chunks = (line[5:].strip() for line in body.splitlines() if line.startswith(b"data:"))
    for chunk in chunks:
        try:
            item = json.loads(chunk)
        except (ValueError, RecursionError):
            continue
        if isinstance(item, dict):
            yield item


def model_calls(body: bytes) -> Iterator[tuple[str, str, dict[str, Any]]]:
    """Join OpenAI Chat or Anthropic Messages tool fragments, including parallel calls."""
    parts: dict[int, dict[str, Any]] = {}
    for frame in _frames(body):
        for choice in frame.get("choices") or []:
            if choice.get("index", 0) != 0:
                continue
            msg = choice.get("delta") or choice.get("message") or {}
            for pos, call in enumerate(msg.get("tool_calls") or []):
                part = parts.setdefault(call.get("index", pos), {"chunks": []})
                if call.get("id"):
                    part["id"] = call["id"]
                f = call.get("function") or {}
                if f.get("name"):
                    part["name"] = part.get("name", "") + f["name"]
                if isinstance(f.get("arguments"), str):
                    part["chunks"].append(f["arguments"])
        for pos, block in enumerate(frame.get("content") or []):
            if isinstance(block, dict) and block.get("type") == "tool_use":
                parts[pos] = {**block, "chunks": []}
        block = frame.get("content_block") or {}
        index = frame.get("index")
        if block.get("type") == "tool_use":
            parts[index] = {**block, "chunks": []}
        delta = frame.get("delta") or {}
        if index in parts and delta.get("type") == "input_json_delta":
            parts[index]["chunks"].append(delta["partial_json"])
    for part in parts.values():
        key, name = part.get("id"), part.get("name")
        if not (isinstance(key, str) and key and isinstance(name, str) and name):
            continue
        args = part.get("input")
        if part["chunks"]:
            try:
                args = json.loads("".join(part["chunks"]))
            except (ValueError, RecursionError):
                args = None
        yield key, name, args if isinstance(args, dict) else {}


_DENIAL = re.compile(
    r"\b(?:user (?:has )?(?:denied|rejected|declined|refused)|"
    r"(?:denied|rejected|declined|refused) by (?:the )?user|"
    r"(?:permission|approval) (?:was )?(?:denied|rejected))\b|用户拒绝",
    re.I,
)


def _result(body: Any, error: bool) -> str:
    if isinstance(body, list):
        body = " ".join(b["text"] for b in body if isinstance(b, dict) and isinstance(b.get("text"), str))
    if isinstance(body, str) and _DENIAL.search(body[:1024]):
        return "rejection_text"
    return "error" if error else "returned"


def model_results(messages: list[dict[str, Any]]) -> Iterator[tuple[str, str]]:
    for msg in messages:
        content = msg.get("content")
        if msg.get("role") == "tool" and isinstance(msg.get("tool_call_id"), str):
            yield msg["tool_call_id"], _result(content, False)
        if msg.get("role") == "user" and isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "tool_result":
                    key = block.get("tool_use_id")
                    if isinstance(key, str):
                        yield key, _result(block.get("content"), block.get("is_error") is True)


def input_object(value: Any) -> dict[str, Any]:
    """Accept a structured input or its exact JSON representation, never prose."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, RecursionError):
            return {}
    if not isinstance(value, dict):
        return {}
    return value["arguments"] if isinstance(value.get("arguments"), dict) else value


def displayed_input(blocks: Any) -> dict[str, Any]:
    if not isinstance(blocks, list) or len(blocks) != 1 or not isinstance(blocks[0], dict):
        return {}
    block = blocks[0].get("content")
    if not isinstance(block, dict) or block.get("type") != "text":
        return {}
    return input_object(block.get("text"))


def shell_summary(args: dict[str, Any]) -> tuple[str, list[str]]:
    """Only classify simple command forms. Never run or expand a command."""
    command = args.get("command") or args.get("cmd") or args.get("script")
    if isinstance(command, list) and all(isinstance(v, str) for v in command):
        words = command
    elif isinstance(command, str):
        if any(c in command for c in "|;&><$\x60\n()"):
            return "compound", []
        try:
            words = shlex.split(command)
        except ValueError:
            return "unparsed", []
    else:
        return "unparsed", []
    if not words:
        return "unparsed", []
    name = words[0].rsplit("/", 1)[-1]
    if name in {"curl", "wget"}:
        return "transfer", [v for v in words[1:] if v.startswith(("http://", "https://"))]
    if name in {"ls", "pwd", "cat", "head", "tail", "grep", "rg", "find", "stat", "wc"}:
        return "inspection", []
    if name in {"pytest", "make"}:
        return "build_or_test", []
    if name in {"python", "python3", "node", "bash", "sh"}:
        return "interpreter", []
    return "other", []

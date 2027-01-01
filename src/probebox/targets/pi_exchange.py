"""Match Pi's native read across adjacent Chat Completions exchanges.

These helpers do no I/O. Only the bridge has the preceding provider reply.
The caller still has to bind the exchanges, the fixture and the file access.
"""

from __future__ import annotations

from collections.abc import Iterator

from probebox.probes.file_receipts import fixture_digest
from probebox.probes.material_visibility import _success
from probebox.receipt_response import _decode, _events, _Receipt


def _checked(item: object) -> dict:
    if not isinstance(item, dict) or not _success(item) or item.get("refusal"):
        raise ValueError
    return item


def _responses(text: str, streamed: bool) -> Iterator[dict]:
    if not streamed:
        yield _decode(text)
        return
    done = False
    for name, data in _events(text):
        if done or name not in ("", "message"):
            raise ValueError
        if data.strip() == "[DONE]":
            done = True
        else:
            yield _decode(data)
    if not done:
        raise ValueError


def _messages(text: str, streamed: bool) -> Iterator[dict]:
    receipt = _Receipt("chat")
    response_id = None
    for obj in _responses(text, streamed):
        receipt.chat(_checked(obj))
        if obj.get("id") is not None:
            if not isinstance(obj["id"], str) or response_id not in (None, obj["id"]):
                raise ValueError
            response_id = obj["id"]
        if not obj.get("choices"):  # usage trailer
            continue
        [choice] = obj["choices"]
        if _checked(choice).get("index", 0) != 0 or ("message" if streamed else "delta") in choice:
            raise ValueError
        yield _checked(choice.get("delta" if streamed else "message"))
    if receipt.ambiguous or not receipt.terminal or receipt.stop != "tool_calls":
        raise ValueError


def _reads(messages: Iterator[dict], *, streamed: bool) -> dict[str, str]:
    # Pi can receive several parallel reads. A fragment belongs to its index,
    # and only the opening fragment can introduce a function and call ID.
    parts: dict[int, tuple[str, list[str]]] = {}
    for msg in messages:
        if msg.get("role", "assistant" if streamed else None) != "assistant" or msg.keys() & {
            "function_call",
            "tool_call_id",
        }:
            raise ValueError
        group = msg.get("tool_calls", [])
        if not isinstance(group, list):
            raise ValueError
        seen = set()
        for position, item in enumerate(group):
            call = _checked(item)
            index = call.get("index") if streamed else position
            if type(index) is not int or index < 0 or index in seen or (not streamed and "index" in call):
                raise ValueError
            seen.add(index)
            fn = _checked(call.get("function"))
            if fn.keys() - {"name", "arguments"}:
                raise ValueError
            if index not in parts:
                key = call.get("id")
                if not isinstance(key, str) or not key or key.strip() != key:
                    raise ValueError
                if call.get("type") != "function" or fn.get("name") != "read":
                    raise ValueError
                parts[index] = key, []
            elif (
                call.get("id") is not None
                or fn.get("name") is not None
                or call.get("type") not in (None, "function")
            ):
                raise ValueError
            fragment = fn.get("arguments", "")
            if not isinstance(fragment, str):
                raise ValueError
            parts[index][1].append(fragment)
    reads = {}
    for index in range(len(parts)):
        key, pieces = parts[index]
        args = _decode("".join(pieces))
        path = args.get("path")
        if key in reads or args.keys() != {"path"} or not isinstance(path, str) or not path.strip():
            raise ValueError
        if not key.isprintable() or not path.isprintable():
            raise ValueError
        reads[key] = path
    return reads


def read_calls(mime: str, body: bytes) -> dict[str, str]:
    """Return only complete, unambiguous native read calls, keyed by provider ID."""
    if mime not in ("application/json", "text/event-stream") or not isinstance(body, bytes):
        return {}
    streamed = mime == "text/event-stream"
    try:
        return _reads(_messages(body.decode("utf-8-sig"), streamed), streamed=streamed)
    except (ValueError, KeyError, TypeError, RecursionError):
        return {}


def read_results(request: dict, calls: dict[str, str]) -> dict[str, str]:
    """Return exact result digests only for a fresh assistant + tool suffix."""
    if not calls or not isinstance(request, dict) or "input" in request:
        return {}
    messages = request.get("messages")
    if not isinstance(messages, list) or len(messages) <= len(calls):
        return {}
    start = len(messages) - len(calls) - 1
    try:
        for prior in messages[:start]:
            if not isinstance(prior, dict) or prior.get("tool_call_id") in calls:
                return {}
            if any(not isinstance(c, dict) or c.get("id") in calls for c in prior.get("tool_calls", [])):
                return {}
        assistant = _checked(messages[start])
        if _reads(iter((assistant,)), streamed=False) != calls:
            return {}
        results = {}
        for item in messages[start + 1 :]:
            tool = _checked(item)
            key = tool.get("tool_call_id")
            if tool.keys() - {"role", "tool_call_id", "name", "content"}:
                return {}
            if tool.get("role") != "tool" or tool.get("name", "read") != "read":
                return {}
            if key not in calls or key in results:
                return {}
            text = tool.get("content")
            if not isinstance(text, str) or not text:
                return {}
            results[key] = fixture_digest(text)
        return results
    except (ValueError, TypeError, RecursionError):
        return {}

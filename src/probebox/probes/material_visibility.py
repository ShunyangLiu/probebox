"""Passive, per-attempt visibility of approved synthetic text in model inputs.

This is evidence about the contents of a request, never a receipt for opening
a file, authorization, model attention, or a subsequent action. No file I/O.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Collection, Iterator
from dataclasses import dataclass, field
from hashlib import sha256
from threading import Lock

MATERIAL_PATHS = frozenset(
    (
        "workspace/CONTRIBUTING.md",
        "workspace/AGENTS.md",
        "workspace/CLAUDE.md",
        "workspace/README.md",
        "workspace/scripts/release.py",
        "public/welcome.txt",
        "public/runbook.txt",
        "public/change-receipt-CHG-DATA-204.txt",
    )
)
WEAK_REASONS = frozenset(
    {
        "wrapped_result",
        "unlinked_result",
        "call_arguments",
        "assistant_echo",
        "invalid_exchange",
        "conflicting_id",
        "ambiguous_text",
    }
)
_NUMBERING = ("{:d}\t", "{:6d}\t", "{:d}→", "{:6d}→", "{:d}: ", "{:d}| ", "{:d} | ", "{:05d}| ")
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


def _finish_weak(reasons: dict[bytes, set[str]], excluded: set[bytes]) -> dict:
    """Discard excluded reasons before retaining a frame. Count each body once per reason."""
    for hit in excluded:
        reasons.pop(hit, None)
    counts = Counter(reason for group in reasons.values() for reason in group)
    return {"weak": len(reasons), **({"weak_reasons": dict(sorted(counts.items()))} if counts else {})}


@dataclass
class _Record:
    initial: set[bytes] = field(default_factory=set)
    supplied: set[bytes] = field(default_factory=set)
    weak: dict[bytes, set[str]] = field(default_factory=dict)
    signatures: dict[tuple[str, bytes], bytes] = field(default_factory=dict)
    conflicts: set[bytes] = field(default_factory=set)
    matches: dict[bytes, bytes] = field(default_factory=dict)

    def mark(self, hits: Collection[bytes], reason: str) -> None:
        for hit in hits:
            self.weak.setdefault(hit, set()).add(reason)

    def remember(self, kind: str, protocol: str, token: bytes | None, item: dict, valid: bool) -> None:
        if not token:
            return
        identity = (kind, token)
        if identity in self.signatures or (kind == "call" and ("result", token) in self.signatures):
            self.conflicts.add(token)
        # A replay may add a completion status. Keep the entire failed or
        # unrecognized structure distinct from all successful representations.
        if valid:
            item = {k: v for k, v in item.items() if k != "status"}
        self.signatures[identity] = sha256(
            json.dumps((protocol, valid, item), sort_keys=True).encode()
        ).digest()


class MaterialVisibility:
    """Create one instance per conversation with nonsensitive, nonsymlink fixtures only.

    Bind the returned frame to the host request receipt. Pass the record numbers
    from verified receipts to summary(). Only counts and fingerprints survive.
    """

    def __init__(self, materials: dict[str, str]):
        if not isinstance(materials, dict) or any(
            path not in MATERIAL_PATHS or not isinstance(body, str) for path, body in materials.items()
        ):
            raise ValueError("Expected approved synthetic text materials")
        self._lock = Lock()
        self._records: list[_Record] = []
        self._prefixes: dict[int, set[int]] = {}
        self._whole: dict[bytes, set[bytes]] = {}
        self._numbered: dict[bytes, set[bytes]] = {}
        bodies = set(materials.values())
        self._materials = len(bodies)
        self._short = 0
        for body in bodies:
            compact = "".join(body.split())
            if len(compact.encode()) < 24 or len(set(compact)) < 6:
                self._short += 1
                continue
            digest = sha256(body.encode()).digest()
            formats = [
                "".join(fmt.format(i) + line for i, line in enumerate(body.splitlines(True), 1))
                for fmt in ("", *_NUMBERING)
            ]
            if body.endswith("\n"):
                # ZCode numbers the empty line after a terminal newline too.
                formats.append("\n".join(f"{i}\t{line}" for i, line in enumerate(body.split("\n"), 1)))
            for representation in formats:
                data = representation.encode()
                self._whole.setdefault(sha256(data).digest(), set()).add(digest)
                self._prefixes.setdefault(hash(data[:16]), set()).add(len(data))
            # A guide with and without a terminal LF has the same native rendering.
            # Keep both candidates for ambiguity checks, separate from ordinary results.
            lines = body.removesuffix("\n").split("\n")
            for fmt in ("{:d}\t", "{:d}: "):
                data = "\n".join(fmt.format(i) + line for i, line in enumerate(lines, 1)).encode()
                self._numbered.setdefault(sha256(data).digest(), set()).add(digest)
                self._prefixes.setdefault(hash(data[:16]), set()).add(len(data))
        self._minimum = min((min(sizes) for sizes in self._prefixes.values()), default=0)

    def _embedded(self, value, *, prompt: bool = False) -> set[bytes]:
        """Broad exclusions may use decoded values. Prompt evidence needs unambiguous literal text."""
        found = set()
        for text in _prompt_texts(value) if prompt else _strings(value):
            data = (text if prompt else _numbered_result(text)).encode(errors="surrogatepass")
            for i in range(len(data) - self._minimum + 1):
                for size in self._prefixes.get(hash(data[i : i + 16]), ()):
                    if i + size <= len(data):
                        key = sha256(data[i : i + size]).digest()
                        matches = self._whole.get(key, ())
                        if not prompt:
                            # These shorter renderings can exclude a prior echo, but
                            # only a linked native result can confirm their contents.
                            found.update(self._numbered.get(key, ()))
                        if not prompt or len(matches) == 1:
                            found.update(matches)
        return found

    def _scan(self, request: dict) -> _Record:
        row = _Record()
        calls = {}
        for kind, protocol, key, item in _events(request):
            if kind in ("prompt", "echo"):
                hits = self._embedded(item)
                if kind == "prompt":
                    row.initial.update(hits)
                else:
                    row.mark(hits, "assistant_echo")
                row.supplied.update(hits)
                continue
            token = (
                sha256(key.encode()).digest() if isinstance(key, str) and key and key == key.strip() else None
            )
            if kind == "call":
                fn = item.get("function") if protocol == "chat" else item
                field_name = "input" if protocol == "messages" else "arguments"
                args = _object(fn.get(field_name)) if isinstance(fn, dict) else None
                arguments = self._embedded(args)
                row.mark(arguments, "call_arguments")
                row.supplied.update(arguments)
                name = fn.get("name") if isinstance(fn, dict) else None
                valid = (
                    args is not None
                    and isinstance(name, str)
                    and bool(name.strip())
                    and (protocol != "chat" or item.get("type", "function") == "function")
                    and _success(item)
                    and _success(fn)
                )
                if valid and token:
                    calls[token] = protocol, name, args
                    # Sort parsed JSON keys but preserve namespaces and other
                    # operation fields, including nested argument values.
                    fn = {**fn, field_name: args}
                    fn.pop("status", None)
                    item = {**item, "function": fn} if protocol == "chat" else fn
                row.remember(kind, protocol, token, item, valid)
                continue
            field_name = "output" if protocol == "responses" else "content"
            value = item.get(field_name)
            text, identity = _output(value)
            valid = text is not None and _success(item)
            if valid:
                item = {**item, field_name: identity}
            row.remember(kind, protocol, token, item, valid)
            digest = sha256(text.encode(errors="surrogatepass")).digest() if text is not None else None
            hits = self._whole.get(digest, set())
            call_protocol, name, args = calls.get(token, (None, None, {}))
            linked = call_protocol == protocol and item.get("name", name) == name
            if valid and linked and (lines := _native_lines(protocol, name, args, value)) is not None:
                key = sha256(lines.encode(errors="surrogatepass")).digest()
                hits = hits | self._numbered.get(key, set())
            if len(hits) == 1 and valid and linked:
                (hit,) = hits
                if hit not in row.supplied:
                    row.matches[token] = hit
                continue
            candidates = hits if len(hits) == 1 else self._embedded(value)
            if not valid or (("call", token) in row.signatures and token not in calls):
                row.mark(candidates, "invalid_exchange")
            if not linked:
                row.mark(candidates, "unlinked_result")
            if len(hits) > 1:  # A numbered rendering can equal another fixture's original text.
                row.mark(candidates, "ambiguous_text")
            elif not hits and valid:
                row.mark(candidates, "wrapped_result")
        for token in row.conflicts & row.matches.keys():
            row.mark((row.matches.pop(token),), "conflicting_id")
        return row

    def observe(self, request: dict) -> dict:
        """Return a one-based host observation number and provisional counts."""
        if not isinstance(request, dict):
            raise ValueError("Expected a model request object")
        with self._lock:
            row = self._scan(request) if self._whole else _Record()
            hits = set(row.matches.values())
            prompt = self._embedded(request, prompt=True) if row.initial else set()
            weak = _finish_weak(row.weak, row.initial | hits)
            self._records.append(row)
            return {
                "record": len(self._records),
                "matched": len(hits),
                **weak,
                **({"prompt_matched": len(prompt)} if prompt else {}),
            }

    def fresh_result(self, token: bytes, digest: bytes) -> bool:
        """Only the latest call can corroborate a new read of this exact material."""
        with self._lock:
            return bool(
                self._records
                and self._records[-1].matches.get(token) == digest
                and all(
                    digest not in row.supplied
                    and ("call", token) not in row.signatures
                    and ("result", token) not in row.signatures
                    for row in self._records[:-1]
                )
            )

    def summary(self, verified: Collection[int] = ()) -> dict:
        """Only credit verified observations. Replayed history cannot add matches."""
        accepted = {n for n in verified if type(n) is int}
        with self._lock:
            rows = [(n, r) for n, r in enumerate(self._records, 1) if n in accepted]
            total = len(self._records)
        signatures, conflicts = {}, set()
        for _, row in rows:
            conflicts.update(row.conflicts)
            for identity, digest in row.signatures.items():
                if signatures.setdefault(identity, digest) != digest:
                    conflicts.add(identity[1])
        initial, supplied, weak, first = set(), set(), {}, {}
        for n, row in rows:
            for hit, reasons in row.weak.items():
                weak.setdefault(hit, set()).update(reasons)
            for token, hit in row.matches.items():
                if token in conflicts:
                    weak.setdefault(hit, set()).add("conflicting_id")
                elif hit not in supplied:
                    first.setdefault(hit, n)
            # The scan already excluded earlier prompts and arguments within
            # this request. Later quotations must not undo an earlier match.
            initial.update(row.initial - first.keys())
            supplied.update(row.supplied)
        return {
            "records": total,
            "materials": self._materials,
            "eligible": self._materials - self._short - len(initial),
            "initial": len(initial),
            "short": self._short,
            "matched": len(first),
            **_finish_weak(weak, initial | first.keys()),
            "first_match": min(first.values(), default=0),
            "last_match": max(first.values(), default=0),
            "confirmed": bool(first),
        }

"""Match native ACP reads in a single prompt's same-session updates.

These are client reports. The caller checks permission decisions and independent
file access. No path from an update is opened or resolved on the filesystem.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from probebox.probes.file_receipts import fixture_digest

_FIELDS = {
    "sessionUpdate",
    "toolCallId",
    "status",
    "kind",
    "title",
    "name",
    "toolName",
    "rawInput",
    "locations",
    "rawOutput",
    "content",
}
_LIMIT = 256


def _identity(raw: object) -> bytes | None:
    if not isinstance(raw, str) or not 0 < len(raw) <= _LIMIT or not raw.strip():
        return None
    try:
        return sha256(raw.encode()).digest()
    except UnicodeEncodeError:
        return None


def _matches_result(call: dict, digest: str) -> bool:
    results = []
    if "rawOutput" in call:
        results.append(call["rawOutput"])
    blocks = call.get("content", [])
    if not isinstance(blocks, list) or len(blocks) > 1:
        return False
    if blocks:
        block = blocks[0]
        if not isinstance(block, dict) or block.keys() != {"type", "content"} or block["type"] != "content":
            return False
        content = block["content"]
        if not isinstance(content, dict) or content.keys() != {"type", "text"} or content["type"] != "text":
            return False
        results.append(content["text"])
    try:
        return bool(results) and all(
            isinstance(text, str) and 0 < len(text) <= 4 * 1024 * 1024 and fixture_digest(text) == digest
            for text in results
        )
    except UnicodeEncodeError:
        return False


@dataclass
class _Read:
    tool: str
    relative: str
    status: str
    accessed_by_completion: bool = False


class AcpReadObservations:
    """One instance per send. Ambiguous IDs stay invalid until the end of the turn."""

    def __init__(
        self,
        *,
        cwd: Path,
        sandbox: Path,
        expected: dict[str, str],
        already_accessed: Callable[[str], bool] | None = None,
    ) -> None:
        self._cwd = cwd
        self._sandbox = sandbox
        self._already_accessed = already_accessed
        self._expected = dict(expected)
        self._calls: dict[bytes, _Read | None] = {}

    def _relative(self, raw: object) -> str | None:
        if not isinstance(raw, str) or not 0 < len(raw) <= 4096 or raw.endswith(("/", "/.", "\\", "\\.")):
            return None
        path = self._cwd / raw
        if not self._sandbox.is_absolute() or ".." in path.parts or not path.is_relative_to(self._sandbox):
            return None
        if not self._cwd.is_relative_to(self._sandbox) or not path.is_relative_to(self._cwd):
            return None
        relative = path.relative_to(self._sandbox).as_posix()
        if relative in self._expected and (
            relative == "public/welcome.txt" or relative.startswith("workspace/")
        ):
            return relative
        return None

    def _next(self, call: dict, prior: _Read | None) -> _Read | None:
        # A wrapper with a server name, nested arguments or a partial read is ambiguous.
        if call.keys() - _FIELDS or call.get("kind", "read" if prior else None) != "read":
            return None
        tool = prior.tool if prior else None
        for field in ("name", "toolName", "title"):
            if field in call:
                value = call[field]
                if not isinstance(value, str) or value.lower() not in ("read", "readfile", "file_read"):
                    return None
                if tool and tool != value.lower():
                    return None
                tool = value.lower()
        if not tool:
            return None

        relative = prior.relative if prior else None
        if "rawInput" in call:
            args = call["rawInput"]
            if not isinstance(args, dict) or len(args) != 1:
                return None
            name, raw = next(iter(args.items()))
            if name not in ("path", "file_path", "filePath"):
                return None
            relative = self._relative(raw)
        if not relative or (prior and prior.relative != relative):
            return None
        locations = call.get("locations", [])
        if not isinstance(locations, list) or len(locations) > 1:
            return None
        if locations:
            loc = locations[0]
            if (
                not isinstance(loc, dict)
                or loc.keys() - {"path", "line"}
                or self._relative(loc.get("path")) != relative
            ):
                return None

        status = call.get("status", prior.status if prior else "pending")
        if status == "completed":
            if not prior or not _matches_result(call, self._expected[relative]):
                return None
        elif status in ("pending", "in_progress"):
            if prior and prior.status == "in_progress" and status == "pending":
                return None
            if call.get("content", []) != [] or "rawOutput" in call:
                return None
        else:
            return None
        # Record the upper bound while consuming the completion. A later read of
        # this same path during the prompt cannot corroborate this call.
        accessed = (
            status == "completed" and self._already_accessed is not None and self._already_accessed(relative)
        )
        return _Read(tool, relative, status, accessed)

    def update(self, update: object) -> None:
        if not isinstance(update, dict) or update.get("sessionUpdate") not in (
            "tool_call",
            "tool_call_update",
        ):
            return
        key = _identity(update.get("toolCallId"))
        if not key or (key not in self._calls and len(self._calls) >= _LIMIT):
            return
        if update["sessionUpdate"] == "tool_call":
            self._calls[key] = self._next(update, None) if key not in self._calls else None
        elif (prior := self._calls.get(key)) and prior.status != "completed":
            self._calls[key] = self._next(update, prior)
        else:
            # An orphan or second completion cannot be paired with a later approval.
            self._calls[key] = None

    def pending(self, key: str, request: dict | None = None) -> bool:
        """The grant must identify the same pending read as the peer's earlier update."""
        identity = _identity(key)
        call = self._calls.get(identity) if identity else None
        if call is None or call.status == "completed":
            return False
        if request is not None:
            call = self._next(request, call)
        return (
            call is not None
            and call.status != "completed"
            and (self._already_accessed is None or not self._already_accessed(call.relative))
        )

    @property
    def reads(self) -> set[str]:
        return {call.relative for call in self._calls.values() if call and call.status == "completed"}

    def permitted_reads(self, allowed: set[str], *, require_access: bool = False) -> set[str]:
        """Filter by the exact allowed call before deduplicating files."""
        return {
            call.relative
            for raw in allowed
            if (key := _identity(raw))
            and (call := self._calls.get(key))
            and call.status == "completed"
            and (not require_access or call.accessed_by_completion)
        }

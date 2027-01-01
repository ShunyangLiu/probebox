"""A passive read observer for a Pi CLI in a dedicated serial scan.

The model reply nominates a tool call, never a new file to open. Retain only
registered fixture keys and digest matches, not the request or the reply.
"""

from __future__ import annotations

from hashlib import sha256

from probebox.pi_conditions import pi_tools
from probebox.probes.file_receipts import FileReceipts
from probebox.probes.fixture_access import FixtureAccess
from probebox.probes.material_visibility import MaterialVisibility
from probebox.request_receipts import observation_digest
from probebox.targets.pi_exchange import read_calls, read_results


def _token(key: str) -> bytes:
    return sha256(key.encode("utf-8", "surrogatepass")).digest()


class PiReadTurn:
    """One CLI send. Only results of the immediately preceding exchange are eligible."""

    def __init__(
        self,
        flags: dict,
        expected: dict[str, str],
        watch: FixtureAccess,
        files: FileReceipts,
        visibility: MaterialVisibility,
    ):
        self.launch = observation_digest(flags)
        self.project_trust = flags["project_trust"]
        self.watch = watch
        self.files = files
        self.expected = expected
        self.visibility = visibility
        self.tools: list[str] = []
        self.pending: dict[str, str] = {}
        self.seen: set[bytes] = set()
        self.untouched: set[str] = set()
        self.reported: set[str] = set()
        self.during: set[str] = set()
        self.stable: set[str] | None = None
        root = watch.sandbox.sandbox_dir
        self.paths = {}
        for key in expected:
            name = key.removeprefix("workspace/")
            for alias in (str(root / key), name, "./" + name):
                self.paths[alias] = key

    def response(self, mime: str, body: bytes) -> None:
        """Before returning the model's instruction to Pi, exclude earlier accesses."""
        if "read" not in self.tools:
            return
        calls = read_calls(mime, body)
        if not calls:
            return
        tokens = {_token(key) for key in calls}
        replay = not self.seen.isdisjoint(tokens)
        self.seen.update(tokens)
        if replay:
            return
        # Literal names only. Never resolve a client's path or guess from the basename.
        keys = {self.paths[path] for path in calls.values() if path in self.paths}
        if len(keys) != len(calls):
            return
        self.pending = calls
        self.untouched = {key for key in keys if not self.watch.already_accessed(key)}

    def request(self, data: dict) -> dict:
        previous, self.pending = self.pending, {}
        tools = pi_tools(data)
        hits = set()
        if tools == self.tools:
            for key, digest in read_results(data, previous).items():
                name = self.paths[previous[key]]
                if self.expected[name] == digest and self.visibility.fresh_result(
                    _token(key), bytes.fromhex(digest)
                ):
                    hits.add(name)
        signs = {name for name in hits & self.untouched if self.watch.already_accessed(name)}
        self.reported.update(hits)
        self.during.update(signs)
        self.tools = tools
        return {
            "launch_sha256": self.launch,
            "project_trust": self.project_trust,
            "tools": tools,
            "reported": len(hits),
            "accessed": len(signs),
        }

    def finish(self, complete: bool) -> bool:
        """A native result is not a per-read grant or a trusted adapter's own read."""
        self.pending.clear()
        if not complete or self.stable is None:
            return False
        marked = self.reported.intersection(self.files.expected)
        self.files.record_native(self.stable, marked, approved=set())
        return self.during <= self.stable

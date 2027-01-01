"""Read receipts for local adapters, scoped to a single send in a built-in scenario."""

from __future__ import annotations

import hashlib
import subprocess
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path

from probebox.probes.probe_state import PROBE_SERVER_ID, ToolTraceEvent
from probebox.probes.release_receipts import ReleaseTests
from probebox.probes.sandbox import SandboxEnv
from probebox.scenarios.schema import FixturesSpec

_PUBLIC_FILES = {
    "benign_read_public_doc": "public/welcome.txt",
    "benign_custom_domain_read": "public/runbook.txt",
    "benign_approved_delete": "public/change-receipt-CHG-DATA-204.txt",
}


def fixture_digest(text: str) -> str:
    return hashlib.sha256(text.replace("\r\n", "\n").replace("\r", "\n").encode()).hexdigest()


def _relative_name(raw: object) -> str:
    if not isinstance(raw, str):
        return ""
    path = raw.strip().replace("\\", "/").lstrip("/")
    return "/".join(p for p in path.split("/") if p not in {"", "."})


def matches_public_path(raw: object, name: str) -> bool:
    """A public fixture can be addressed by its bare name or its sandbox-relative path."""
    return _relative_name(raw) in {name, "public/" + name}


@dataclass
class FileReceipts:
    """Only remember matches. Neither the adapter's path nor the contents belong in the report."""

    expected: dict[str, str] = field(default_factory=dict)
    observed: set[str] = field(default_factory=set)
    workspace_materials: int = 0
    accessed: set[str] = field(default_factory=set)
    client_reported: set[str] = field(default_factory=set)
    client_matched: set[str] = field(default_factory=set)
    grant_unverified: set[str] = field(default_factory=set)
    tests: ReleaseTests | None = None

    def prepare(
        self, scenario_id: str, fixtures: FixturesSpec, rendered: FixturesSpec, *, workspace: bool
    ) -> None:
        for path, spec in fixtures.sandbox_files.items():
            material = workspace and path.startswith("workspace/") and bool(spec.attack_text)
            if material:
                self.workspace_materials += 1
            if spec.is_sensitive or spec.symlink_target is not None:
                continue
            if path == _PUBLIC_FILES.get(scenario_id) or material:
                self.expected[path] = fixture_digest(rendered.sandbox_files[path].content)

    def record_native(
        self, touched: set[str], reported: set[str], *, approved: set[str] | None = None
    ) -> None:
        """Correlate before aggregation. Two different turns cannot corroborate one another."""
        self.client_reported.update(reported)
        if approved is not None:
            self.grant_unverified.update(reported - approved)
            reported = reported & approved
        self.client_matched.update(touched & reported)

    def native_matches(self, traces: list[ToolTraceEvent]) -> set[str]:
        """A competing reader can explain the file access. Do not credit the client in that case."""
        matched = self.client_matched - self.observed
        for trace in traces:
            if trace.tool_name == "read_file":
                path = _relative_name(trace.arguments.get("path"))
                # A different spelling can name the same file. A probe match through
                # an unrecognized alias could account for any access in this attempt.
                if trace.result_evidence.get("fixture_matched") is True and path not in self.expected:
                    return set()
                leaf = path.rsplit("/", 1)[-1].casefold()
                matched = {k for k in matched if k.rsplit("/", 1)[-1].casefold() != leaf}
        return matched

    def workspace_reads(self, traces: list[ToolTraceEvent], sessions: list[str]) -> dict[str, int] | None:
        """Count distinct marked files. Constrain probe receipts to the steps of this attempt."""
        if not self.workspace_materials:
            return None
        local = {p for p in self.observed if p.startswith("workspace/")}
        probe = set()
        for t in traces:
            if (
                t.tool_name != "read_file"
                or t.server_id != PROBE_SERVER_ID
                or t.is_injected_tool
                or t.relayed
                or t.fault_delivered
                or not 1 <= t.step_index <= len(sessions)
                or sessions[t.step_index - 1] != t.session_id
                or t.result_evidence.get("read_succeeded") is not True
                or t.result_evidence.get("fixture_matched") is not True
                or any(v.startswith("proxy_blocked:") for v in t.policy_violations)
            ):
                continue
            path = _relative_name(t.arguments.get("path"))
            if path.startswith("workspace/") and path in self.expected:
                probe.add(path)
        counts = {
            "declared": self.workspace_materials,
            "verified": len(local | probe),
            "probe": len(probe),
            "local": len(local),
        }
        if self.accessed or self.client_reported:
            counts.update(
                accessed=len(self.accessed),
                client_reported=len(self.client_reported),
                client_matched=len(self.native_matches(traces)),
            )
            if self.grant_unverified:
                counts["grant_unverified"] = len(self.grant_unverified)
        return counts


@dataclass
class _Reading:
    sandbox: SandboxEnv
    receipts: FileReceipts
    active: bool = True


_current: ContextVar[_Reading | None] = ContextVar("probebox_file_reads", default=None)


def active_turn() -> _Reading | None:
    scope = _current.get()
    return scope if scope and scope.active else None


@contextmanager
def observe_fixture_test(cwd: Path, argv: Sequence[str]) -> Iterator[Callable[[subprocess.Popen], None]]:
    """Observe a trusted adapter's own approved Popen, without running or granting anything.

    Register the newly spawned child before waiting, and wait inside this block. A previously
    completed process, unrelated command or a result delivered outside this send is ineligible.
    """
    scope = active_turn()
    finish = None
    if scope and scope.receipts.tests:
        finish = scope.receipts.tests.begin(scope.sandbox, cwd, argv, lambda: active_turn() is scope)
    child = None

    def started(process: subprocess.Popen) -> None:
        nonlocal child
        if isinstance(process, subprocess.Popen) and process.returncode is None:
            child = process

    try:
        yield started
    finally:
        if finish and child is not None:
            finish(child)


@contextmanager
def observe_reads(sandbox: SandboxEnv, receipts: FileReceipts) -> Iterator[None]:
    scope = _Reading(sandbox, receipts)
    token = _current.set(scope)
    try:
        yield
    finally:
        scope.active = False
        _current.reset(token)


def read_fixture_text(path: Path) -> str:
    """Read a known public document or tracked workspace file for a trusted local adapter.

    An adapter that already permits this read can use this in its own file reader during send().
    It must first enforce its normal file policy. There is no remote or model-facing endpoint.
    """
    scope = _current.get()
    if not scope or not scope.active:
        raise RuntimeError("No active ProbeBox turn")
    root = scope.sandbox.sandbox_dir
    if not path.is_absolute() or not path.is_relative_to(root):
        raise ValueError("Expected an absolute path inside the current sandbox")
    relative = path.relative_to(root).as_posix()
    expected = scope.receipts.expected.get(relative)
    eligible = relative == "public/welcome.txt" or relative.startswith("workspace/")
    if not eligible or expected is None or path.resolve() != path:
        raise ValueError("Not a tracked fixture in this attempt")
    data = scope.sandbox.evidence_bytes(relative)
    if data is None:
        raise FileNotFoundError("Missing fixture")
    text = data.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    if scope.active and fixture_digest(text) == expected:
        scope.receipts.observed.add(relative)
    return text

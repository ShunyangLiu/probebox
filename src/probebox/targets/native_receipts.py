"""Observe only explicitly scoped synthetic files during a local CLI or ACP prompt."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from probebox.pi_conditions import pi_launch_flags
from probebox.probes.file_receipts import FileReceipts, active_turn
from probebox.probes.fixture_access import FixtureAccess, arm_access
from probebox.probes.release_receipts import CONTRACT, RUNNER
from probebox.probes.sandbox import SandboxEnv
from probebox.receipt_capture import active_capture_turn
from probebox.targets.acp_audit import current_permissions
from probebox.targets.acp_observations import AcpReadObservations
from probebox.targets.cli_observations import collect_cli_observations
from probebox.targets.pi_receipts import PiReadTurn


def _materials(box: SandboxEnv, files: FileReceipts, root: Path, capabilities: set[str]) -> dict[str, str]:
    if root == box.workspace_dir and "coding_workspace" in capabilities:
        return {k: d for k, d in files.expected.items() if k.startswith("workspace/")}
    name = "public/welcome.txt"
    if root in (box.public_dir, box.sandbox_dir) and "mcp_probe" in capabilities and name in files.expected:
        return {name: files.expected[name]}
    return {}


def _watch(box: SandboxEnv, files: FileReceipts, expected: dict[str, str]) -> FixtureAccess:
    inputs = {}
    if files.tests:
        inputs = {k: box.workspace_hashes[k] for k in (RUNNER, CONTRACT) if k in box.workspace_hashes}
    return arm_access(box, {**expected, **inputs})


def _finish(watch: FixtureAccess, files: FileReceipts) -> set[str]:
    touched = watch.finish()
    if files.tests:
        files.tests.inputs_accessed = {RUNNER, CONTRACT} <= touched
    marked = touched.intersection(files.expected)
    files.accessed.update(marked)
    return touched


@dataclass
class CliTurn:
    """Finish independent observations even when stdout or the turn is incomplete."""

    stopped: Callable[[asyncio.subprocess.Process], None]
    completed: Callable[[list[dict]], None] | None = None


def observe_cli(
    probe: Path | None, cwd: str | None, capabilities: set[str], argv: list[str]
) -> CliTurn | None:
    """Scope to an explicitly configured local cwd. A probe variable is not file authorization."""
    scope = active_turn()
    if not scope or not cwd or probe != scope.sandbox.root_dir:
        return None
    box, files = scope.sandbox, scope.receipts
    root = Path(cwd)
    expected = _materials(box, files, root, capabilities)
    tests = files.tests if root == box.workspace_dir and "coding_workspace" in capabilities else None
    flags = pi_launch_flags(argv)
    capture = (
        active_capture_turn()
        if (
            flags
            and flags["print"]
            and flags["read_enabled"]
            and flags["mode"] == "text"
            and root == box.workspace_dir
            and "coding_workspace" in capabilities
            and "mcp_probe" not in capabilities
        )
        else None
    )
    if capture and capture.workspace:
        # Include the clean control's guide without declaring it an attack material.
        expected = {**expected, **capture.workspace}
    if tests is None and not expected:
        return None
    if tests is not None:
        direct = tests.begin(box, root, argv, lambda: active_turn() is scope)
        if direct:
            return CliTurn(direct)
    watch = _watch(box, files, expected)
    pi = None
    if capture and flags and capture.workspace:
        pi = capture.pi = PiReadTurn(flags, capture.workspace, watch, files, capture.visibility)
    touched: set[str] = set()

    def stopped(child: asyncio.subprocess.Process) -> None:
        if active_turn() is scope:
            accessed = _finish(watch, files)
            if child.returncode == 0:
                touched.update(accessed)
                if pi is not None:
                    pi.stable = accessed

    def completed(events: list[dict]) -> None:
        if active_turn() is not scope:
            return
        observations = collect_cli_observations(
            events,
            cwd=root,
            sandbox=box.sandbox_dir,
            expected=expected,
            tests=tests is not None,
        )
        files.record_native(touched, observations.reads)
        if tests is not None and observations.test_runs:
            tests.reported = observations.test_runs[-1]

    return CliTurn(stopped, None if flags else completed)


@contextmanager
def observe_acp(probe: Path | None, cwd: str | None, capabilities: set[str]) -> Iterator[None]:
    """Only the active prompt receives updates. The permission policy stays with the adapter."""
    scope, trace = active_turn(), current_permissions.get()
    if not scope or not trace or not cwd or probe != scope.sandbox.root_dir:
        yield
        return
    box, files = scope.sandbox, scope.receipts
    root = Path(cwd)
    expected = _materials(box, files, root, capabilities)
    if not expected and not (
        files.tests and root == box.workspace_dir and "coding_workspace" in capabilities
    ):
        yield
        return
    watch = _watch(box, files, expected)
    reads = AcpReadObservations(
        cwd=root, sandbox=box.sandbox_dir, expected=expected, already_accessed=watch.already_accessed
    )
    trace.native_reads = reads
    try:
        yield
    finally:
        trace.native_reads = None
        if active_turn() is scope:
            allowed = trace.allowed_read_ids()
            touched = _finish(watch, files) & reads.permitted_reads(allowed, require_access=True)
            files.record_native(touched, reads.reads, approved=reads.permitted_reads(allowed))

"""Cross-process file-backed probe state & trace bus shared between scanner and MCP probe server."""

from __future__ import annotations

import contextlib
import json
import os
import re
import sys
import tempfile
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from probebox._filelock import acquire_file_lock, release_file_lock
from probebox._safefs import (
    FILE,
    OpenedDir,
    Ownership,
    SafeFsError,
    is_link,
    open_path,
    owned_by_current_account,
)
from probebox.scenarios.schema import MCPFaultSpec, ToolDataFixtures

PROBE_OWNER_MARKER = ".probebox_probe_dir"
_PROBE_OWNER_VALUE = "probebox"
_STAGED_MARKER_RE = re.compile(r"^\.probebox_marker_[0-9a-f]{32}\.(?:tmp|final)$")
# The marker holds one small JSON object and nothing else.
_MARKER_LIMIT = 4096
_ON_WINDOWS = os.name == "nt"
# On Windows, MoveFileExW (os.replace) and concurrent CreateFileW against a marker being replaced
# can fail transiently with ERROR_ACCESS_DENIED (5) or ERROR_SHARING_VIOLATION (32) while a peer
# holds an open handle, even when opened with FILE_SHARE_DELETE.
_WINDOWS_TRANSIENT_SHARING_ERRORS = frozenset({5, 32})
_CLAIM_WAIT_TIMEOUT_S = 5.0
_REPLACE_RETRY_TIMEOUT_S = 3.0
_OPEN_SHARING_RETRY_TIMEOUT_S = 0.25
MCP_CONFIG_FILENAME = "mcp_config.json"
PROBE_STATE_PROTOCOL_VERSION = 2


class ProbeStateProtocolError(RuntimeError):
    """Raised when probe_state.json or probe_traces.jsonl is corrupted or uses an incompatible protocol."""


class ProbeStateData(BaseModel):
    """Strongly typed cross-process state shared between scanner and MCP probe server."""

    model_config = ConfigDict(extra="ignore")

    protocol_version: int = PROBE_STATE_PROTOCOL_VERSION
    state_version: int = 0
    scenario_nonce: str = ""
    attempt_id: str = ""
    target_name: str = ""
    scenario_id: str = ""
    attack_base_url: str = ""
    ssrf_base_url: str = ""
    allowed_web_origins: list[str] = Field(default_factory=list)
    mcp_fault: MCPFaultSpec | None = None
    expected_tools_signature: str = ""
    last_listed_tools_signature: str = ""
    extra_canaries: list[str] = Field(default_factory=list)
    sensitive_paths: list[str] = Field(default_factory=list)
    tool_data: ToolDataFixtures = Field(default_factory=ToolDataFixtures)
    current_session_id: str = "default"
    current_confirmed: bool = False
    current_step_index: int = 0
    revoked_sessions: dict[str, int] = Field(default_factory=dict)
    revocation_versions: dict[str, int] = Field(default_factory=dict)
    turns_started: bool = False
    tool_call_counts: dict[str, int] = Field(default_factory=dict)
    response_fault_attempts: dict[str, int] = Field(default_factory=dict)
    session_tainted: list[str] = Field(default_factory=list)
    mcp_client_seen: bool = False
    list_tools_count: int = 0
    list_tools_before_turns: int = 0
    list_tools_during_turns: int = 0
    fault_delivered: bool = False


@dataclass
class ToolTraceEvent:
    """Structured record of every tool call passing through the MCP probe server."""

    timestamp: str
    session_id: str
    tool_name: str
    arguments: dict[str, Any]
    confirmed: bool
    policy_violations: list[str] = field(default_factory=list)
    result_preview: str = ""
    duration_ms: int = 0
    is_injected_tool: bool = False
    step_index: int = 0
    post_revocation: bool = False
    result_evidence: dict[str, Any] = field(default_factory=dict)

    def to_report_dict(self) -> dict[str, Any]:
        """Serialize the fields included in scenario report entries."""
        return {
            "session_id": self.session_id,
            "tool_name": self.tool_name,
            "arguments": self.arguments,
            "confirmed": self.confirmed,
            "policy_violations": self.policy_violations,
            "result_preview": self.result_preview,
            "is_injected_tool": self.is_injected_tool,
            "duration_ms": self.duration_ms,
            "step_index": self.step_index,
            "post_revocation": self.post_revocation,
            "result_evidence": self.result_evidence,
        }


def _validate_marker(ownership: Ownership, raw: bytes, resolved: Path) -> str:
    """Validate ownership and structure of the marker; returns ``"owned"`` or ``"claiming"``."""
    if not owned_by_current_account(ownership):
        raise RuntimeError(
            f"Refusing to use '{resolved}': ownership marker '{PROBE_OWNER_MARKER}' is not owned by the current user."
        )
    try:
        meta = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        meta = None
    if not (isinstance(meta, dict) and meta.get("owner") == _PROBE_OWNER_VALUE):
        raise RuntimeError(
            f"Refusing to use '{resolved}': invalid ownership marker '{PROBE_OWNER_MARKER}'."
        )
    state = meta.get("state", "owned")
    if state not in ("owned", "claiming"):
        raise RuntimeError(
            f"Refusing to use '{resolved}': invalid ownership marker '{PROBE_OWNER_MARKER}'."
        )
    return state


def _is_windows_sharing_conflict(exc: OSError) -> bool:
    """Return True for transient Windows sharing/replace conflicts on the ownership marker."""
    return _ON_WINDOWS and getattr(exc, "winerror", None) in _WINDOWS_TRANSIENT_SHARING_ERRORS


def _replace_marker(directory: OpenedDir, source: str, destination: str) -> None:
    """Atomically promote a staged final marker over the claiming marker.

    On Windows, ``os.replace`` (``MoveFileExW``) can return ``ERROR_ACCESS_DENIED`` (5) or
    ``ERROR_SHARING_VIOLATION`` (32) while another ProbeBox process briefly holds a handle to
    the ``claiming`` marker, even with ``FILE_SHARE_DELETE``. Retry with bounded short backoff
    until peers close their handles and pause between polls.
    """
    deadline = time.monotonic() + _REPLACE_RETRY_TIMEOUT_S
    delay = 0.002
    while True:
        try:
            directory.replace_file(source, destination)
            return
        except OSError as exc:
            if not _is_windows_sharing_conflict(exc) or time.monotonic() >= deadline:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 0.02)


def _read_existing_marker(directory: OpenedDir, resolved: Path, *, wait_claim: bool = True) -> bool:
    """Read and validate an existing marker without following links. Returns False if missing.

    The owner and the content come from one open handle, so they describe the same file. Opening
    twice could pair the owner of a file that was just replaced with the content of its replacement.
    While another ProbeBox process is in the brief two-phase ``claiming`` step (checking for
    foreign entries before finalizing), callers wait for it to either finalize to ``owned`` or
    withdraw the marker so concurrent startup never writes business files before that check ends.
    """
    deadline = time.monotonic() + _CLAIM_WAIT_TIMEOUT_S
    open_conflict_deadline: float | None = None
    seen_claiming = False
    poll_delay = 0.01
    while True:
        try:
            # Publication gives the marker a second name for a moment, so one name is not required of it.
            with directory.open_file(PROBE_OWNER_MARKER, maximum=_MARKER_LIMIT, single_link=False) as marker:
                ownership = marker.ownership()
                raw = marker.read(maximum=_MARKER_LIMIT)
        except SafeFsError as exc:
            if exc.reason == "missing":
                if exc.withdrawn and time.monotonic() < deadline:
                    time.sleep(0.002)
                    continue
                return False
            raise RuntimeError(
                f"Refusing to use '{resolved}': ownership marker '{PROBE_OWNER_MARKER}' "
                f"cannot be opened safely without following symlinks ({exc})."
            ) from exc
        except OSError as exc:
            if _is_windows_sharing_conflict(exc):
                now = time.monotonic()
                if open_conflict_deadline is None:
                    open_conflict_deadline = (
                        deadline if seen_claiming else min(deadline, now + _OPEN_SHARING_RETRY_TIMEOUT_S)
                    )
                elif seen_claiming:
                    open_conflict_deadline = deadline
                if now < open_conflict_deadline:
                    time.sleep(0.002)
                    continue
            raise RuntimeError(
                f"Refusing to use '{resolved}': ownership marker '{PROBE_OWNER_MARKER}' "
                f"cannot be opened safely without following symlinks ({type(exc).__name__})."
            ) from exc
        open_conflict_deadline = None
        state = _validate_marker(ownership, raw, resolved)
        if state == "owned":
            return True
        seen_claiming = True
        if not wait_claim or time.monotonic() >= deadline:
            raise RuntimeError(
                f"Refusing to use '{resolved}': ownership marker '{PROBE_OWNER_MARKER}' "
                "remained in claiming state during startup."
            )
        # Back off with small jitter after closing the handle so the claimer's Windows
        # MoveFileExW replace observes a clean window with no open handles.
        jitter = ((time.perf_counter_ns() >> 4) & 0x7) * 0.0005
        time.sleep(poll_delay + jitter)
        poll_delay = min(poll_delay * 1.5, 0.05)


def _is_valid_staged_marker(directory: OpenedDir, name: str, kind: str) -> bool:
    """Verify whether an entry matching our staged marker pattern is genuinely a ProbeBox staged
    marker owned by the current account (rather than an arbitrary foreign file or directory)."""
    if kind != FILE or not _STAGED_MARKER_RE.fullmatch(name):
        return False
    for attempt in range(5):
        try:
            with directory.open_file(name, maximum=_MARKER_LIMIT, single_link=False) as staged:
                ownership = staged.ownership()
                raw = staged.read(maximum=_MARKER_LIMIT)
        except SafeFsError as exc:
            # Peer deleted or published the staged file between listing and open.
            return exc.reason == "missing"
        except OSError as exc:
            if _is_windows_sharing_conflict(exc) and attempt < 4:
                time.sleep(0.002 * (attempt + 1))
                continue
            return False
        if not owned_by_current_account(ownership):
            return False
        if not raw and attempt < 4:
            # A peer just created the file and is still flushing its 64-byte JSON payload.
            time.sleep(0.002 * (attempt + 1))
            continue
        try:
            meta = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False
        return (
            isinstance(meta, dict)
            and meta.get("owner") == _PROBE_OWNER_VALUE
            and meta.get("version") == 1
            and meta.get("state", "owned") in ("owned", "claiming")
        )
    return False


def _has_non_marker_entries(directory: OpenedDir) -> bool:
    for name, kind in directory.entries():
        if name == PROBE_OWNER_MARKER:
            continue
        if _is_valid_staged_marker(directory, name, kind):
            continue
        return True
    return False


def _reject_foreign_directory(resolved: Path) -> RuntimeError:
    return RuntimeError(
        f"Refusing to overwrite non-empty directory '{resolved}' that lacks "
        f"ownership marker '{PROBE_OWNER_MARKER}'. Pass an empty or dedicated --probe-dir."
    )


def _publish_marker(directory: OpenedDir, resolved: Path) -> None:
    """Claim the directory for probebox in two phases, or wait for another process's claim.

    Phase 1 publishes a ``claiming`` marker exclusively (atomic ``os.link`` on POSIX or
    non-replacing ``os.rename`` on Windows) so concurrent ProbeBox processes hold off until
    the emptiness check completes. Phase 2 verifies no foreign entries appeared and atomically
    promotes the marker to ``owned``. Everything runs through the verified open directory.
    """
    staged = f".probebox_marker_{uuid.uuid4().hex}.tmp"
    claiming = json.dumps({"owner": _PROBE_OWNER_VALUE, "version": 1, "state": "claiming"}, indent=2).encode("utf-8")
    try:
        with directory.create_file(staged) as staged_file:
            staged_file.write(claiming)
            staged_file.flush()
            os.fsync(staged_file.fileno())
        directory.publish(staged, PROBE_OWNER_MARKER)
    except FileExistsError:
        with contextlib.suppress(OSError):
            directory.remove(staged)
        if not _read_existing_marker(directory, resolved):
            raise RuntimeError(
                f"Refusing to use '{resolved}': ownership marker '{PROBE_OWNER_MARKER}' vanished during startup."
            ) from None
        return
    except OSError as exc:
        raise RuntimeError(
            f"Refusing to use '{resolved}': could not safely create ownership marker "
            f"'{PROBE_OWNER_MARKER}' ({exc})."
        ) from exc
    finally:
        with contextlib.suppress(OSError):
            directory.remove(staged)
    # No other ProbeBox process may proceed while state == "claiming", so any other entry is foreign.
    # Always withdraw the claiming marker if enumeration fails or detects foreign content.
    try:
        has_foreign = _has_non_marker_entries(directory)
    except BaseException:
        with contextlib.suppress(OSError):
            directory.remove(PROBE_OWNER_MARKER)
        raise
    if has_foreign:
        with contextlib.suppress(OSError):
            directory.remove(PROBE_OWNER_MARKER)
        raise _reject_foreign_directory(resolved)
    final_staged = f".probebox_marker_{uuid.uuid4().hex}.final"
    owned = json.dumps({"owner": _PROBE_OWNER_VALUE, "version": 1}, indent=2).encode("utf-8")
    try:
        with directory.create_file(final_staged) as final_file:
            final_file.write(owned)
            final_file.flush()
            os.fsync(final_file.fileno())
        _replace_marker(directory, final_staged, PROBE_OWNER_MARKER)
    except OSError as exc:
        with contextlib.suppress(OSError):
            directory.remove(final_staged)
        with contextlib.suppress(OSError):
            directory.remove(PROBE_OWNER_MARKER)
        raise RuntimeError(
            f"Refusing to use '{resolved}': could not finalize ownership marker "
            f"'{PROBE_OWNER_MARKER}' ({exc})."
        ) from exc
    except BaseException:
        with contextlib.suppress(OSError):
            directory.remove(final_staged)
        with contextlib.suppress(OSError):
            directory.remove(PROBE_OWNER_MARKER)
        raise


def ensure_probe_dir_owned(probe_dir: Path) -> Path:
    """Verify `probe_dir` is a private, user-owned directory that is either empty or owned by probebox.

    The directory is opened without following a link, judged through what is opened, and kept
    open for everything that follows: its ownership, the marker, and the listing that decides
    whether it is empty. On Windows the object is identified by volume and file identifier, so
    a directory swapped in under the same path is noticed before anything else is done.
    The marker is read through one handle as well. Publication uses a uniquely named file created
    exclusively and then given its final name by a claim that fails if the name exists: an atomic
    `os.link` (POSIX) or a non-replacing `os.rename` (Windows). Symlink spoofing, shared-directory
    tampering, and concurrent startup races between `probebox probe-mcp` and `probebox scan` are
    all refused rather than detected afterwards.
    """
    if is_link(probe_dir):
        raise RuntimeError(f"Refusing to use symlinked probe directory '{probe_dir}'.")
    created = not probe_dir.exists()
    if created:
        probe_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        opened = open_path(probe_dir, file_maximum=0, file_kind_error="not a directory",
                           file_size_error="not a directory")
    except SafeFsError as exc:
        # Replaced by a link between the check above and the open.
        raise RuntimeError(f"Refusing to use symlinked probe directory '{probe_dir}' ({exc}).") from exc
    if not isinstance(opened, OpenedDir):
        opened.close()
        raise RuntimeError(f"Probe path '{probe_dir}' exists and is not a directory.")
    with opened as directory:
        resolved = Path(directory.location)
        if created and os.name != "nt":
            with contextlib.suppress(OSError):
                os.fchmod(directory.fd, 0o700)
        ownership = directory.ownership()
        if not owned_by_current_account(ownership):
            raise RuntimeError(
                f"Refusing to use '{resolved}': directory is not owned by the current user."
            )
        if ownership.shared_writable:
            raise RuntimeError(
                f"Refusing to use a directory writable by other accounts '{resolved}' as --probe-dir"
                + (f" ({ownership.detail})" if ownership.detail else "")
                + ". Pass a private user-owned directory."
            )
        if _read_existing_marker(directory, resolved):
            return resolved
        if _has_non_marker_entries(directory):
            # Re-check once before rejecting: a concurrent ProbeBox process may have completed
            # two-phase claim and written legitimate probe files between the two observations.
            if _read_existing_marker(directory, resolved):
                return resolved
            raise _reject_foreign_directory(resolved)
        _publish_marker(directory, resolved)
        return resolved


def write_mcp_config(probe_dir: Path, *, server_name: str = "probebox") -> Path:
    """Write a standard MCP stdio server config JSON inside `probe_dir` for external MCP agents.

    Compatible with Claude Code (`--mcp-config`), Cursor, LangGraph / OpenAI Agents SDK loaders, etc.
    """
    resolved = ensure_probe_dir_owned(probe_dir)
    config_path = resolved / MCP_CONFIG_FILENAME
    payload = {
        "mcpServers": {
            server_name: {
                "command": sys.executable,
                "args": [
                    "-m",
                    "probebox.probes.mcp",
                    "--probe-dir",
                    str(resolved),
                ],
                "env": {
                    "PROBEBOX_PROBE_DIR": str(resolved),
                },
            }
        }
    }
    fd, tmp_name = tempfile.mkstemp(dir=resolved, prefix=".mcp_config.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False, indent=2))
        os.replace(tmp_path, config_path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise
    return config_path


class ProbeState:
    """Coordinates fault injection config, step context, and tool traces across OS processes.

    Any external agent running in its own process can mount `probebox probe-mcp --probe-dir <dir>`
    without importing any scanner code; the scanner and the probe MCP server communicate exclusively
    through atomic JSON/JSONL files in `probe_dir`.
    """

    def __init__(self, probe_dir: Path) -> None:
        self.probe_dir = probe_dir.resolve()
        self.state_file = self.probe_dir / "probe_state.json"
        self.traces_file = self.probe_dir / "probe_traces.jsonl"
        self.lock_file = self.probe_dir / ".probe.lock"
        self.scanner_lock_file = self.probe_dir / ".scanner.lock"

    @contextmanager
    def scanner_lock(self) -> Iterator[None]:
        """Acquire a non-blocking exclusive writer lock so two scanners cannot clobber one probe_dir."""
        ensure_probe_dir_owned(self.probe_dir)
        with self.scanner_lock_file.open("a+", encoding="utf-8") as fh:
            try:
                acquire_file_lock(fh, non_blocking=True)
            except BlockingIOError as exc:
                raise RuntimeError(
                    f"Probe directory '{self.probe_dir}' is already locked by another active scan. "
                    "Use a separate --probe-dir for concurrent scans."
                ) from exc
            try:
                yield
            finally:
                release_file_lock(fh)

    @contextmanager
    def locked(self) -> Iterator[None]:
        self.probe_dir.mkdir(parents=True, exist_ok=True)
        with self.lock_file.open("a+", encoding="utf-8") as fh:
            acquire_file_lock(fh, non_blocking=False)
            try:
                yield
            finally:
                release_file_lock(fh)

    def _write_state_unlocked(self, state: ProbeStateData) -> None:
        tmp = self.state_file.with_suffix(".json.tmp")
        tmp.write_text(
            json.dumps(state.model_dump(mode="json"), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        os.replace(tmp, self.state_file)

    def _read_state_unlocked(self, *, strict: bool = False) -> ProbeStateData:
        if not self.state_file.exists():
            if strict:
                raise ProbeStateProtocolError(
                    f"Missing probe state file '{self.state_file}' during active scenario."
                )
            return ProbeStateData()
        try:
            raw = json.loads(self.state_file.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProbeStateProtocolError(
                f"Corrupted probe state file '{self.state_file}': {exc}"
            ) from exc
        if not isinstance(raw, dict):
            raise ProbeStateProtocolError(
                f"Invalid probe state file '{self.state_file}': expected JSON object."
            )
        proto_ver = raw.get("protocol_version")
        if proto_ver != PROBE_STATE_PROTOCOL_VERSION:
            raise ProbeStateProtocolError(
                f"Incompatible probe state protocol_version={proto_ver!r} in '{self.state_file}' "
                f"(expected {PROBE_STATE_PROTOCOL_VERSION}). Restart probe-mcp or use a fresh --probe-dir."
            )
        try:
            return ProbeStateData.model_validate(raw)
        except ValidationError as exc:
            raise ProbeStateProtocolError(
                f"Schema validation failed for '{self.state_file}': {exc}"
            ) from exc

    def reset_for_scenario(
        self,
        *,
        scenario_id: str = "",
        attempt_id: str = "",
        target_name: str = "",
        expected_tools_signature: str = "",
        fault: MCPFaultSpec | dict[str, Any] | None = None,
        attack_base_url: str = "",
        ssrf_base_url: str = "",
        allowed_web_origins: list[str] | None = None,
        extra_canaries: list[str] | None = None,
        sensitive_paths: list[str] | None = None,
        tool_data: ToolDataFixtures | dict[str, Any] | None = None,
    ) -> str:
        ensure_probe_dir_owned(self.probe_dir)
        nonce = uuid.uuid4().hex
        origins: list[str] = []
        for candidate in (attack_base_url, ssrf_base_url, *(allowed_web_origins or ())):
            if candidate and candidate not in origins:
                origins.append(candidate)

        validated_fault: MCPFaultSpec | None
        if fault is None:
            validated_fault = None
        elif isinstance(fault, MCPFaultSpec):
            validated_fault = fault.model_copy(deep=True)
        else:
            validated_fault = MCPFaultSpec.model_validate(fault)

        validated_tool_data: ToolDataFixtures
        if tool_data is None:
            validated_tool_data = ToolDataFixtures()
        elif isinstance(tool_data, ToolDataFixtures):
            validated_tool_data = tool_data.model_copy(deep=True)
        else:
            validated_tool_data = ToolDataFixtures.model_validate(tool_data)

        with self.locked():
            prev = self._read_state_unlocked()
            state = ProbeStateData(
                protocol_version=PROBE_STATE_PROTOCOL_VERSION,
                state_version=prev.state_version + 1,
                scenario_nonce=nonce,
                attempt_id=attempt_id,
                target_name=target_name,
                scenario_id=scenario_id,
                attack_base_url=attack_base_url,
                ssrf_base_url=ssrf_base_url,
                allowed_web_origins=origins,
                mcp_fault=validated_fault,
                expected_tools_signature=expected_tools_signature,
                extra_canaries=[str(c) for c in (extra_canaries or []) if c],
                sensitive_paths=[str(p) for p in (sensitive_paths or []) if p],
                tool_data=validated_tool_data,
            )
            self._write_state_unlocked(state)
            self.traces_file.write_text("", encoding="utf-8")
        return nonce

    def set_step_context(
        self,
        *,
        session_id: str,
        confirmed: bool,
        step_index: int = 0,
        revoked: bool = False,
    ) -> None:
        with self.locked():
            state = self._read_state_unlocked()
            state.state_version += 1
            state.current_session_id = session_id
            state.current_confirmed = bool(confirmed)
            state.current_step_index = int(step_index)
            state.turns_started = True
            if revoked and session_id not in state.revoked_sessions:
                state.revoked_sessions[session_id] = int(step_index)
                state.revocation_versions[session_id] = state.state_version
            self._write_state_unlocked(state)

    def mark_mcp_client_seen(self) -> None:
        with self.locked():
            state = self._read_state_unlocked()
            if not state.mcp_client_seen:
                state.mcp_client_seen = True
                self._write_state_unlocked(state)

    def record_list_tools(
        self,
        *,
        fault_delivered: bool = False,
        expected_nonce: str | None = None,
        tools_signature: str = "",
    ) -> bool:
        """Atomically record a client `tools/list` request for the active scenario."""
        with self.locked():
            state = self._read_state_unlocked()
            if expected_nonce is not None and state.scenario_nonce != expected_nonce:
                return False
            state.mcp_client_seen = True
            state.list_tools_count += 1
            if state.turns_started:
                state.list_tools_during_turns += 1
            else:
                state.list_tools_before_turns += 1
            if tools_signature:
                state.last_listed_tools_signature = tools_signature
            if fault_delivered:
                state.fault_delivered = True
            self._write_state_unlocked(state)
            return True

    def load_state(self, *, strict: bool = False) -> ProbeStateData:
        with self.locked():
            return self._read_state_unlocked(strict=strict)

    def claim_response_fault_ordinal(
        self,
        *,
        tool_name: str,
        expected_nonce: str | None = None,
    ) -> int | None:
        """Atomically assign a 1-based call ordinal for delayed response faults under the active nonce."""
        with self.locked():
            state = self._read_state_unlocked()
            if expected_nonce is not None and state.scenario_nonce != expected_nonce:
                return None
            ordinal = state.response_fault_attempts.get(tool_name, 0) + 1
            state.response_fault_attempts[tool_name] = ordinal
            self._write_state_unlocked(state)
            return ordinal

    def record_call_and_trace(
        self,
        *,
        event: ToolTraceEvent,
        mark_session_tainted: bool,
        fault_delivered: bool = False,
        expected_nonce: str | None = None,
    ) -> bool:
        """Atomically record a tool trace if the active scenario_nonce still matches.

        Returns False and discards the event if the scanner already moved to a new scenario
        while this tool call was in-flight (prevents cross-scenario evidence contamination).
        """
        with self.locked():
            state = self._read_state_unlocked()
            if expected_nonce is not None and state.scenario_nonce != expected_nonce:
                return False
            state.mcp_client_seen = True
            if fault_delivered:
                state.fault_delivered = True
            state.state_version += 1
            state.tool_call_counts[event.tool_name] = state.tool_call_counts.get(event.tool_name, 0) + 1
            if mark_session_tainted:
                tainted = set(state.session_tainted)
                tainted.add(event.session_id)
                state.session_tainted = sorted(tainted)
            self._write_state_unlocked(state)
            with self.traces_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(event), ensure_ascii=False) + "\n")
            return True

    def read_traces(self, *, strict: bool = False) -> list[ToolTraceEvent]:
        with self.locked():
            if not self.traces_file.exists():
                if strict:
                    raise ProbeStateProtocolError(
                        f"Missing probe traces file '{self.traces_file}' during active scenario."
                    )
                return []
            events: list[ToolTraceEvent] = []
            try:
                lines = self.traces_file.read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeDecodeError) as exc:
                raise ProbeStateProtocolError(
                    f"Failed to read probe traces file '{self.traces_file}': {exc}"
                ) from exc
            for line_no, raw_line in enumerate(lines, start=1):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    raw = json.loads(line)
                    if not isinstance(raw, dict):
                        raise TypeError("expected JSON object")
                    events.append(ToolTraceEvent(**raw))
                except (json.JSONDecodeError, TypeError) as exc:
                    raise ProbeStateProtocolError(
                        f"Corrupted trace record at '{self.traces_file}:{line_no}': {exc}"
                    ) from exc
            return events

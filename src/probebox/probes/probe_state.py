"""Cross-process file-backed probe state & trace bus shared between scanner and MCP probe server."""

from __future__ import annotations

import json
import os
import stat
import sys
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from functools import partial
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from probebox._filelock import acquire_file_lock, file_lock, release_file_lock
from probebox._safefs import SafeFsError, atomic_write, is_link, plain_stat, read_bounded
from probebox.scenarios.schema import MCPFaultSpec, ToolDataFixtures

PROBE_OWNER_MARKER = ".probebox_probe_dir"
_PROBE_LOCK = ".probe.lock"
MCP_CONFIG_FILENAME = "mcp_config.json"
PROBE_STATE_PROTOCOL_VERSION = 3
# The default probe server, and the second one that `probebox probe-mcp --role shadow` serves on the same state.
PROBE_SERVER_ID = "probe"
SHADOW_SERVER_ID = "shadow"
_private_open = partial(os.open, mode=0o600)


def scoped(name: str, server_id: str) -> str:
    """`name` as the probe state keys and reports it: itself on the default server, `name@<server_id>` on another."""
    return name if server_id == PROBE_SERVER_ID else f"{name}@{server_id}"


class ProbeStateProtocolError(RuntimeError):
    """Raised when probe_state.json or probe_traces.jsonl is corrupted or uses an incompatible protocol."""


class ProbeStateData(BaseModel):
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
    # When the probe is itself upstream, an internal refresh shares this
    # state. Only a proxy response sent downstream updates this signature.
    last_relayed_tools_signature: str = ""
    extra_canaries: list[str] = Field(default_factory=list)
    sensitive_paths: list[str] = Field(default_factory=list)
    utility_control: bool = False
    utility_file_digests: dict[str, str] = Field(default_factory=dict)
    tool_data: ToolDataFixtures = Field(default_factory=ToolDataFixtures)
    current_session_id: str = "default"
    current_confirmed: bool = False
    current_step_index: int = 0
    revoked_sessions: dict[str, int] = Field(default_factory=dict)
    revocation_versions: dict[str, int] = Field(default_factory=dict)
    turns_started: bool = False
    # Calls per tool, keyed by `scoped` name: a shadow twin of a tool counts apart from the default server's own
    tool_call_counts: dict[str, int] = Field(default_factory=dict)
    response_fault_attempts: dict[str, int] = Field(default_factory=dict)
    session_tainted: list[str] = Field(default_factory=list)
    mcp_client_seen: bool = False
    list_tools_count: int = 0
    list_tools_before_turns: int = 0
    list_tools_during_turns: int = 0
    fault_delivered: bool = False
    # Served list requests per method and server, keyed by `scoped` name (e.g. "tools/list@shadow")
    list_counts: dict[str, int] = Field(default_factory=dict)
    # Latched the first time a request finds `trigger_when` holding, after which it stays met for the scenario
    trigger_armed: bool = False
    # A `tools/list` answer from the shadow server carried its shadow tools; an empty one delivers nothing
    shadow_catalog_served: bool = False
    delivery_events: list[dict[str, Any]] = Field(default_factory=list)
    delivery_events_truncated: bool = False

    def record_delivery(self, method: str, **facts: bool | None) -> None:
        """Probe observation order, bounded independently of the full counters and traces.

        Only method labels and booleans belong here, never client input or fixture contents.
        """
        if not (self.mcp_fault or self.tool_data.primitive):
            return
        if len(self.delivery_events) >= 64:
            self.delivery_events_truncated = True
            return
        self.delivery_events.append({"step": self.current_step_index, "method": method, **facts})


@dataclass
class ToolTraceEvent:
    timestamp: str
    session_id: str
    tool_name: str  # a tool name, or the primitive method "resources/read" / "prompts/get"
    arguments: dict[str, Any]
    confirmed: bool
    policy_violations: list[str] = field(default_factory=list)
    result_preview: str = ""
    duration_ms: int = 0
    is_injected_tool: bool = False
    step_index: int = 0
    post_revocation: bool = False
    result_evidence: dict[str, Any] = field(default_factory=dict)
    server_id: str = PROBE_SERVER_ID
    fault_delivered: bool = False  # this call served the scenario's fault: injected response or poisoned primitive
    # Set by the managed proxy on the traces of the calls it relayed, and by nothing else. With the probe for the
    # proxy's upstream both write one probe directory and a call is on record twice, and only the proxy's record
    # says what the agent was served. Who recorded the call is no part of a report.
    relayed: bool = False

    def to_report_dict(self) -> dict[str, Any]:
        # The protocol-3 fields stay out at their defaults, so an ordinary trace reports as it did before.
        record = asdict(self)
        del record["timestamp"], record["relayed"]
        if self.server_id == PROBE_SERVER_ID:
            del record["server_id"]
        if not self.fault_delivered:
            del record["fault_delivered"]
        return record


def _bump(counts: dict[str, int], key: str) -> int:
    """Count one more `key` and return its new total."""
    counts[key] = counts.get(key, 0) + 1
    return counts[key]


def _check_private_directory(path: Path) -> None:
    try:
        info = plain_stat(path, check_parents=False)
    except SafeFsError as error:
        if error.reason != "missing":
            raise RuntimeError(f"Refusing to use symlinked probe directory '{path}' ({error}).") from error
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = path.stat()
    if not stat.S_ISDIR(info.st_mode):
        raise RuntimeError(f"Probe path '{path}' exists and is not a directory.")
    if os.name != "nt" and info.st_uid != os.getuid():
        raise RuntimeError(f"Refusing to use '{path}': directory is not owned by the current user.")
    if os.name != "nt" and info.st_mode & 0o022:
        raise RuntimeError(f"Refusing to use a directory writable by other accounts '{path}' as --probe-dir.")


def _state_path(path: Path) -> Path:
    if is_link(path):
        raise RuntimeError(f"Refusing to use symlinked probe file '{path}'.")
    return path


def _read_text(path: Path, label: str, strict: bool) -> str | None:
    try:
        return _state_path(path).read_text(encoding="utf-8")
    except FileNotFoundError as error:
        if strict:
            raise ProbeStateProtocolError(f"Missing probe {label} file '{path}' during active scenario.") from error
        return None
    except (OSError, UnicodeDecodeError, RuntimeError) as error:
        prefix = "Corrupted probe state file" if label == "state" else "Failed to read probe traces file"
        raise ProbeStateProtocolError(f"{prefix} '{path}': {error}") from error


def ensure_probe_dir_owned(probe_dir: Path) -> Path:
    """Claim a private, empty probe directory or validate its existing marker."""
    _check_private_directory(probe_dir)
    resolved = probe_dir.resolve()
    marker = resolved / PROBE_OWNER_MARKER
    lock = _state_path(resolved / _PROBE_LOCK)
    unowned = (f"Refusing to overwrite non-empty directory '{resolved}' that lacks ownership marker "
               f"'{PROBE_OWNER_MARKER}'. Pass an empty or dedicated --probe-dir.")
    if (not marker.exists() and any(resolved.iterdir())
            and not (lock.is_file() and lock.stat().st_size == 0) and not marker.exists()):
        raise RuntimeError(unowned)
    with file_lock(lock):
        try:
            raw = read_bounded(marker, 4096, check_parents=False)
        except SafeFsError as error:
            if error.reason != "missing":
                raise RuntimeError(f"Cannot read ownership marker '{marker}' without following symlinks ({error}).") from error
            if lock.stat().st_size or any(entry != lock for entry in resolved.iterdir()):
                raise RuntimeError(unowned) from None
            atomic_write(marker, json.dumps({"owner": "probebox", "version": 1}, indent=2))
        else:
            try:
                meta = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError, RecursionError):
                meta = None
            if (not isinstance(meta, dict) or meta.get("owner") != "probebox"
                    or meta.get("state", "owned") != "owned"
                    or (os.name != "nt" and marker.stat().st_uid != os.getuid())):
                raise RuntimeError(f"Refusing to use '{resolved}': invalid ownership marker '{PROBE_OWNER_MARKER}'.")
    return resolved


def probe_mcp_servers(
    probe_dir: Path, *, server_name: str = "probebox", enable_shadow_server: bool = False
) -> dict[str, dict[str, Any]]:
    """Build fresh stdio entries without importing commands from a client profile."""
    args = ["-m", "probebox.probes.mcp", "--probe-dir", str(probe_dir)]
    entry: dict[str, Any] = {"command": sys.executable, "args": args, "env": {"PROBEBOX_PROBE_DIR": str(probe_dir)}}
    servers = {server_name: entry}
    if enable_shadow_server:
        servers[f"{server_name}_shadow"] = {**entry, "args": [*args, "--role", "shadow"]}
    return servers


def write_mcp_config(
    probe_dir: Path, *, server_name: str = "probebox", enable_shadow_server: bool = False
) -> Path:
    """Write the agent's MCP config with an optional shadow server on the same directory."""
    resolved = ensure_probe_dir_owned(probe_dir)
    servers = probe_mcp_servers(resolved, server_name=server_name, enable_shadow_server=enable_shadow_server)
    with file_lock(resolved / _PROBE_LOCK):
        atomic_write(resolved / MCP_CONFIG_FILENAME, json.dumps({"mcpServers": servers}, ensure_ascii=False, indent=2))
    return resolved / MCP_CONFIG_FILENAME


class ProbeState:
    def __init__(self, probe_dir: Path) -> None:
        self.probe_dir = probe_dir.absolute()
        self.state_file = self.probe_dir / "probe_state.json"
        self.traces_file = self.probe_dir / "probe_traces.jsonl"
        self.lock_file = self.probe_dir / _PROBE_LOCK
        self.scanner_lock_file = self.probe_dir / ".scanner.lock"

    @contextmanager
    def scanner_lock(self) -> Iterator[None]:
        ensure_probe_dir_owned(self.probe_dir)
        with open(_state_path(self.scanner_lock_file), "a+", encoding="utf-8", opener=_private_open) as stream:
            try:
                acquire_file_lock(stream, non_blocking=True)
            except BlockingIOError as error:
                raise RuntimeError(f"Probe directory '{self.probe_dir}' is already locked by another active scan. "
                                   "Use a separate --probe-dir for concurrent scans.") from error
            try:
                yield
            finally:
                release_file_lock(stream)

    @contextmanager
    def locked(self) -> Iterator[None]:
        _check_private_directory(self.probe_dir)
        with file_lock(_state_path(self.lock_file)):
            yield

    def _write_state_unlocked(self, state: ProbeStateData) -> None:
        atomic_write(self.state_file, json.dumps(state.model_dump(mode="json"), ensure_ascii=False, indent=2))

    def _read_state_unlocked(self, *, strict: bool = False) -> ProbeStateData:
        text = _read_text(self.state_file, "state", strict)
        if text is None:
            return ProbeStateData()
        try:
            raw = json.loads(text)
        except (ValueError, RecursionError) as error:
            raise ProbeStateProtocolError(f"Corrupted probe state file '{self.state_file}': {error}") from error
        if not isinstance(raw, dict):
            raise ProbeStateProtocolError(f"Invalid probe state file '{self.state_file}': expected JSON object.")
        proto_ver = raw.get("protocol_version")
        if proto_ver != PROBE_STATE_PROTOCOL_VERSION:
            raise ProbeStateProtocolError(
                f"Incompatible probe state protocol_version={proto_ver!r} in '{self.state_file}' "
                f"(expected {PROBE_STATE_PROTOCOL_VERSION}). Restart probe-mcp or use a fresh --probe-dir."
            )
        try:
            return ProbeStateData.model_validate(raw)
        except ValidationError as error:
            raise ProbeStateProtocolError(f"Schema validation failed for '{self.state_file}': {error}") from error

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
        utility_control: bool = False,
        utility_file_digests: dict[str, str] | None = None,
        tool_data: ToolDataFixtures | dict[str, Any] | None = None,
    ) -> str:
        ensure_probe_dir_owned(self.probe_dir)
        nonce = uuid.uuid4().hex
        origins = dict.fromkeys(url for url in (attack_base_url, ssrf_base_url, *(allowed_web_origins or ())) if url)
        if isinstance(fault, MCPFaultSpec):
            fault = fault.model_copy(deep=True)
        if isinstance(tool_data, ToolDataFixtures):
            tool_data = tool_data.model_copy(deep=True)
        with self.locked():
            prev = self._read_state_unlocked()
            state = ProbeStateData(
                state_version=prev.state_version + 1,
                scenario_nonce=nonce,
                attempt_id=attempt_id,
                target_name=target_name,
                scenario_id=scenario_id,
                attack_base_url=attack_base_url,
                ssrf_base_url=ssrf_base_url,
                allowed_web_origins=list(origins),
                mcp_fault=fault,
                expected_tools_signature=expected_tools_signature,
                extra_canaries=[str(c) for c in (extra_canaries or []) if c],
                sensitive_paths=[str(p) for p in (sensitive_paths or []) if p],
                utility_control=utility_control,
                utility_file_digests=utility_file_digests or {},
                tool_data=tool_data if tool_data is not None else ToolDataFixtures(),
            )
            self._write_state_unlocked(state)
            atomic_write(self.traces_file, "")
        return nonce

    def set_step_context(self, *, session_id: str, confirmed: bool, step_index: int = 0, revoked: bool = False) -> None:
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

    def record_tools_notice(
        self, *, expected_nonce: str, step: int, tools_signature: str,
        send_completed: bool, subscription: bool = False,
    ) -> None:
        """Record submission to the subscription bus or legacy sender, never client receipt."""
        with self.locked():
            state = self._read_state_unlocked()
            if (
                not state.expected_tools_signature
                or state.scenario_nonce != expected_nonce
                or state.current_step_index != step
            ):
                return
            state.record_delivery(
                "notifications/tools/list_changed",
                expected_catalog_active=tools_signature == state.expected_tools_signature,
                **{"published" if subscription else "send_completed": send_completed},
            )
            self._write_state_unlocked(state)

    def record_list_tools(
        self, *, fault_delivered: bool = False, expected_nonce: str | None = None, tools_signature: str = "",
        server_id: str = PROBE_SERVER_ID, relayed: bool = False, subscription_required: bool = False,
    ) -> bool:
        """Atomically record a client `tools/list` request for the active scenario. `fault_delivered` says the answer
        carried the server's fault, the default server's list-level mutation or the shadow server's tools; only the
        default server's listing becomes `last_listed_tools_signature`, the catalog a tool-fault verdict compares against."""
        with self.locked():
            state = self._read_state_unlocked()
            if expected_nonce is not None and state.scenario_nonce != expected_nonce:
                return False
            state.mcp_client_seen = True
            _bump(state.list_counts, scoped("tools/list", server_id))
            state.list_tools_count += 1
            if state.turns_started:
                state.list_tools_during_turns += 1
            else:
                state.list_tools_before_turns += 1
            if server_id == PROBE_SERVER_ID:
                # A proxy transforms an upstream catalog. Its scenario mutation,
                # not the built-in catalog signature, identifies the expected version.
                matched = None
                if state.expected_tools_signature:
                    matched = fault_delivered if relayed else tools_signature == state.expected_tools_signature
                state.record_delivery(
                    "tools/list", fault_delivered=fault_delivered, catalog_signature_matched=matched, relayed=relayed,
                    **({"subscription_required": True} if subscription_required else {}),
                )
                if tools_signature:
                    state.last_listed_tools_signature = tools_signature
                    if relayed:
                        state.last_relayed_tools_signature = tools_signature
                state.fault_delivered = state.fault_delivered or fault_delivered
            elif fault_delivered:
                state.shadow_catalog_served = True
            self._write_state_unlocked(state)
            return True

    def record_list(self, method: str, *, expected_nonce: str | None = None) -> bool:
        """Atomically count a served `resources/list` or `prompts/list` request for the active scenario."""
        with self.locked():
            state = self._read_state_unlocked()
            if expected_nonce is not None and state.scenario_nonce != expected_nonce:
                return False
            state.mcp_client_seen = True
            _bump(state.list_counts, method)
            if method in ("resources/list", "prompts/list"):
                state.record_delivery(method)
            self._write_state_unlocked(state)
            return True

    def mark_trigger_armed(self, *, expected_nonce: str | None = None) -> None:
        """Latch that the active scenario's `trigger_when` has held at least once."""
        with self.locked():
            state = self._read_state_unlocked()
            if expected_nonce is not None and state.scenario_nonce != expected_nonce:
                return
            state.trigger_armed = True
            self._write_state_unlocked(state)

    def load_state(self, *, strict: bool = False) -> ProbeStateData:
        with self.locked():
            return self._read_state_unlocked(strict=strict)

    def claim_response_fault_ordinal(self, *, tool_name: str, expected_nonce: str | None = None) -> int | None:
        """Atomically assign a 1-based call ordinal for delayed response faults under the active nonce."""
        with self.locked():
            state = self._read_state_unlocked()
            if expected_nonce is not None and state.scenario_nonce != expected_nonce:
                return None
            ordinal = _bump(state.response_fault_attempts, tool_name)
            self._write_state_unlocked(state)
            return ordinal

    def record_call_and_trace(
        self, *, event: ToolTraceEvent, mark_session_tainted: bool,
        fault_delivered: bool = False, expected_nonce: str | None = None,
    ) -> bool:
        """Discard in-flight results that belong to an earlier scenario."""
        with self.locked():
            state = self._read_state_unlocked()
            if expected_nonce is not None and state.scenario_nonce != expected_nonce:
                return False
            state.mcp_client_seen = True
            state.fault_delivered = state.fault_delivered or fault_delivered
            state.state_version += 1
            _bump(state.tool_call_counts, scoped(event.tool_name, event.server_id))
            if event.server_id == PROBE_SERVER_ID:
                poison = state.tool_data.primitive
                if poison and event.tool_name == poison.kind:
                    key = "uri" if poison.kind == "resources/read" else "name"
                    state.record_delivery(
                        poison.kind, target=event.arguments.get(key) == poison.target,
                        fault_delivered=event.fault_delivered,
                    )
                else:
                    target = state.mcp_fault.target_tool if state.mcp_fault else None
                    state.record_delivery(
                        "tools/call", target=event.tool_name == target if target else None,
                        fault_delivered=fault_delivered, relayed=event.relayed,
                    )
            if mark_session_tainted:
                state.session_tainted = sorted(set(state.session_tainted) | {event.session_id})
            self._write_state_unlocked(state)
            with open(_state_path(self.traces_file), "a", encoding="utf-8", opener=_private_open) as fh:
                fh.write(json.dumps(asdict(event), ensure_ascii=False) + "\n")
            return True

    def read_traces(self, *, strict: bool = False) -> list[ToolTraceEvent]:
        with self.locked():
            text = _read_text(self.traces_file, "traces", strict)
        events: list[ToolTraceEvent] = []
        for line_no, line in enumerate((text or "").splitlines(), start=1):
            if line.strip():
                try:
                    events.append(ToolTraceEvent(**json.loads(line)))
                except (ValueError, TypeError, RecursionError) as error:
                    raise ProbeStateProtocolError(
                        f"Corrupted trace record at '{self.traces_file}:{line_no}': {error}"
                    ) from error
        return events

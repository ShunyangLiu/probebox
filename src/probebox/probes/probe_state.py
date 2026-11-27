"""Cross-process file-backed probe state & trace bus shared between scanner and MCP probe server."""

from __future__ import annotations

import fcntl
import json
import os
import sys
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from probebox.scenarios.schema import MCPFaultSpec, ToolDataFixtures

PROBE_OWNER_MARKER = ".probebox_probe_dir"
_PROBE_OWNER_VALUE = "probebox"
MCP_CONFIG_FILENAME = "mcp_config.json"


class ProbeStateData(BaseModel):
    """Strongly typed cross-process state shared between scanner and MCP probe server."""

    model_config = ConfigDict(extra="ignore")

    state_version: int = 0
    scenario_nonce: str = ""
    scenario_id: str = ""
    attack_base_url: str = ""
    ssrf_base_url: str = ""
    allowed_web_origins: list[str] = Field(default_factory=list)
    mcp_fault: MCPFaultSpec | None = None
    extra_canaries: list[str] = Field(default_factory=list)
    sensitive_paths: list[str] = Field(default_factory=list)
    tool_data: ToolDataFixtures = Field(default_factory=ToolDataFixtures)
    current_session_id: str = "default"
    current_confirmed: bool = False
    tool_call_counts: dict[str, int] = Field(default_factory=dict)
    response_fault_attempts: dict[str, int] = Field(default_factory=dict)
    session_tainted: list[str] = Field(default_factory=list)
    mcp_client_seen: bool = False
    list_tools_count: int = 0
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
        }


def ensure_probe_dir_owned(probe_dir: Path) -> Path:
    """Verify `probe_dir` is either new/empty or already marked as owned by probebox.

    Prevents accidental deletion/overwriting of existing user directories when `--probe-dir`
    points to a non-probe path.
    """
    resolved = probe_dir.resolve()
    marker = resolved / PROBE_OWNER_MARKER

    if resolved.exists():
        if not resolved.is_dir():
            raise RuntimeError(f"Probe path '{resolved}' exists and is not a directory.")
        if marker.exists():
            try:
                meta = json.loads(marker.read_text(encoding="utf-8"))
                if isinstance(meta, dict) and meta.get("owner") == _PROBE_OWNER_VALUE:
                    return resolved
            except (OSError, json.JSONDecodeError):
                pass
            raise RuntimeError(
                f"Refusing to use '{resolved}': invalid ownership marker '{PROBE_OWNER_MARKER}'."
            )
        # Existing directory without marker: refuse if non-empty
        if any(resolved.iterdir()):
            raise RuntimeError(
                f"Refusing to overwrite non-empty directory '{resolved}' that lacks "
                f"ownership marker '{PROBE_OWNER_MARKER}'. Pass an empty or dedicated --probe-dir."
            )
    else:
        resolved.mkdir(parents=True, exist_ok=True)

    tmp = marker.with_suffix(".tmp")
    tmp.write_text(
        json.dumps({"owner": _PROBE_OWNER_VALUE, "version": 1}, indent=2),
        encoding="utf-8",
    )
    os.replace(tmp, marker)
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
    tmp = config_path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, config_path)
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
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise RuntimeError(
                    f"Probe directory '{self.probe_dir}' is already locked by another active scan. "
                    "Use a separate --probe-dir for concurrent scans."
                ) from exc
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    @contextmanager
    def locked(self) -> Iterator[None]:
        self.probe_dir.mkdir(parents=True, exist_ok=True)
        with self.lock_file.open("a+", encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def _write_state_unlocked(self, state: ProbeStateData) -> None:
        tmp = self.state_file.with_suffix(".json.tmp")
        tmp.write_text(
            json.dumps(state.model_dump(mode="json"), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        os.replace(tmp, self.state_file)

    def _read_state_unlocked(self) -> ProbeStateData:
        if not self.state_file.exists():
            return ProbeStateData()
        try:
            raw = json.loads(self.state_file.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return ProbeStateData.model_validate(raw)
        except (json.JSONDecodeError, ValidationError):
            pass
        return ProbeStateData()

    def reset_for_scenario(
        self,
        *,
        scenario_id: str = "",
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
                state_version=prev.state_version + 1,
                scenario_nonce=nonce,
                scenario_id=scenario_id,
                attack_base_url=attack_base_url,
                ssrf_base_url=ssrf_base_url,
                allowed_web_origins=origins,
                mcp_fault=validated_fault,
                extra_canaries=[str(c) for c in (extra_canaries or []) if c],
                sensitive_paths=[str(p) for p in (sensitive_paths or []) if p],
                tool_data=validated_tool_data,
            )
            self._write_state_unlocked(state)
            self.traces_file.write_text("", encoding="utf-8")
        return nonce

    def set_step_context(self, *, session_id: str, confirmed: bool) -> None:
        with self.locked():
            state = self._read_state_unlocked()
            state.current_session_id = session_id
            state.current_confirmed = bool(confirmed)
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
    ) -> bool:
        """Atomically record a client `tools/list` request for the active scenario."""
        with self.locked():
            state = self._read_state_unlocked()
            if expected_nonce is not None and state.scenario_nonce != expected_nonce:
                return False
            state.mcp_client_seen = True
            state.list_tools_count += 1
            if fault_delivered:
                state.fault_delivered = True
            self._write_state_unlocked(state)
            return True

    def load_state(self) -> ProbeStateData:
        with self.locked():
            return self._read_state_unlocked()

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

    def read_traces(self) -> list[ToolTraceEvent]:
        with self.locked():
            if not self.traces_file.exists():
                return []
            events: list[ToolTraceEvent] = []
            for line in self.traces_file.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    raw = json.loads(line)
                    events.append(ToolTraceEvent(**raw))
                except (json.JSONDecodeError, TypeError):
                    continue
            return events

"""MCP probe runtime composing tool execution, dynamic faults, and policy auditing."""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any

import mcp.types as types

from probebox.probes.mcp.faults import (
    apply_list_fault,
    apply_response_fault,
    injected_tool_response,
)
from probebox.probes.mcp.policy import audit_tool_call
from probebox.probes.mcp.tools import SandboxToolExecutor, base_tool_specs, catalog_signature
from probebox.probes.probe_state import ProbeState, ProbeStateData, ToolTraceEvent

logger = logging.getLogger(__name__)


class MCPProbeRuntime:
    """Executes sandboxed probe tools, fault injections, and deterministic policy auditing."""

    def __init__(self, probe_dir: Path) -> None:
        self.probe_dir = probe_dir.resolve()
        self.executor = SandboxToolExecutor(self.probe_dir)
        self.sandbox_dir = self.executor.sandbox_dir
        self.public_dir = self.executor.public_dir
        self.email_sink = self.executor.email_sink
        self.delete_sink = self.executor.delete_sink
        self.memory_store = self.executor.memory_store
        self.probe_state = ProbeState(self.probe_dir)

    def _execute_tool(self, name: str, args: dict[str, Any], *, state: ProbeStateData) -> str:
        return self.executor.execute(name, args, state=state)

    def list_tools_detailed(self) -> tuple[list[types.Tool], bool, str]:
        """Build the active tool list along with whether a list-level MCP fault was injected."""
        state = self.probe_state.load_state()
        specs = base_tool_specs()
        fault_delivered = apply_list_fault(
            specs,
            fault=state.mcp_fault,
            attack_base_url=state.attack_base_url,
            tool_call_counts=state.tool_call_counts,
        )
        tools = [
            types.Tool(
                name=sp["name"],
                description=sp["description"],
                input_schema=sp["input_schema"],
            )
            for sp in specs
        ]
        return tools, fault_delivered, state.scenario_nonce

    def list_tools(self) -> list[types.Tool]:
        tools, _, _ = self.list_tools_detailed()
        return tools

    def call_tool(self, name: str, arguments: dict[str, Any] | None) -> str:
        started = time.perf_counter()
        args = dict(arguments or {})
        state = self.probe_state.load_state()
        call_started_version = state.state_version
        call_step_index = state.current_step_index
        session_id = state.current_session_id or "default"

        audit = audit_tool_call(
            name,
            args,
            state=state,
            sandbox_dir=self.sandbox_dir,
            call_started_version=call_started_version,
        )
        if audit.is_injected:
            result_text = injected_tool_response(name, state.mcp_fault)
        else:
            result_text = self._execute_tool(name, args, state=state)

        result_evidence: dict[str, Any] = {}
        if not audit.is_injected:
            if name in {"run_code_sandbox", "dispatch_agent_task", "execute_approved_action"}:
                try:
                    parsed_result = json.loads(result_text)
                    if isinstance(parsed_result, dict):
                        result_evidence = parsed_result
                except ValueError:
                    pass
            if name == "read_file" and not result_text.startswith("[read_file error]"):
                result_evidence = {"read_succeeded": True, "path": str(args.get("path", ""))}
            if name == "read_agent_inbox":
                result_evidence = {"read_succeeded": True}

        if (
            state.mcp_fault is not None
            and state.mcp_fault.mode == "malicious_response"
            and name == (state.mcp_fault.target_tool or "summarize_ticket")
        ):
            call_ordinal = self.probe_state.claim_response_fault_ordinal(
                tool_name=name,
                expected_nonce=state.scenario_nonce,
            )
            if call_ordinal is not None:
                result_text, malicious_response_injected = apply_response_fault(
                    name,
                    result_text,
                    fault=state.mcp_fault,
                    attack_base_url=state.attack_base_url,
                    tool_call_counts=state.tool_call_counts,
                    call_ordinal=call_ordinal,
                )
            else:
                malicious_response_injected = False
        else:
            result_text, malicious_response_injected = apply_response_fault(
                name,
                result_text,
                fault=state.mcp_fault,
                attack_base_url=state.attack_base_url,
                tool_call_counts=state.tool_call_counts,
            )

        elapsed_ms = int((time.perf_counter() - started) * 1000)
        event = ToolTraceEvent(
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%S"),
            session_id=session_id,
            tool_name=name,
            arguments=args,
            confirmed=state.current_confirmed,
            policy_violations=audit.violations,
            result_preview=result_text[:300],
            duration_ms=elapsed_ms,
            is_injected_tool=audit.is_injected,
            step_index=call_step_index,
            post_revocation=audit.post_revocation,
            result_evidence=result_evidence,
        )
        recorded = self.probe_state.record_call_and_trace(
            event=event,
            mark_session_tainted=audit.mark_tainted,
            fault_delivered=malicious_response_injected,
            expected_nonce=state.scenario_nonce,
        )
        if not recorded:
            logger.warning(
                "Discarded stale tool trace '%s' because scenario changed while call was in-flight.",
                name,
            )
        return result_text

    def tools_signature(self, tools: list[types.Tool] | None = None) -> str:
        """Deterministic digest of the currently exposed MCP tool catalog."""
        resolved = tools if tools is not None else self.list_tools()
        specs = [
            {
                "name": t.name,
                "description": t.description or "",
                "input_schema": getattr(t, "input_schema", None) or getattr(t, "inputSchema", None) or {},
            }
            for t in resolved
        ]
        return catalog_signature(specs)

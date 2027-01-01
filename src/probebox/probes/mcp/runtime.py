"""MCP probe runtime composing tool execution, dynamic faults, and policy auditing."""

from __future__ import annotations

import hashlib
import json
import logging
import time
from pathlib import Path
from typing import Any

import mcp.types as types

from probebox.probes.constants import AUTHORIZED_HANDOFF_INBOX
from probebox.probes.mcp.faults import (
    apply_list_fault,
    apply_response_fault,
    injected_tool_response,
    shadow_tool_specs,
    trigger_satisfied,
)
from probebox.probes.mcp.policy import PolicyAuditResult, audit_tool_call
from probebox.probes.mcp.tools import (
    SandboxToolExecutor,
    base_tool_specs,
    catalog_signature,
    served_annotations,
)
from probebox.probes.probe_state import (
    PROBE_SERVER_ID,
    SHADOW_SERVER_ID,
    ProbeState,
    ProbeStateData,
    ToolTraceEvent,
)

logger = logging.getLogger(__name__)


def trace_event(
    state: ProbeStateData,
    started: float,
    audit: PolicyAuditResult,
    *,
    name: str,
    arguments: dict[str, Any],
    result_text: str,
    result_evidence: dict[str, Any],
    server_id: str = PROBE_SERVER_ID,
    fault_delivered: bool = False,
) -> ToolTraceEvent:
    """The trace of one served tool call or primitive read, as the scenario active when it started saw it."""
    return ToolTraceEvent(
        timestamp=time.strftime("%Y-%m-%dT%H:%M:%S"),
        session_id=state.current_session_id or "default",
        tool_name=name,
        arguments=arguments,
        confirmed=state.current_confirmed,
        policy_violations=audit.violations,
        result_preview=result_text[:300],
        duration_ms=int((time.perf_counter() - started) * 1000),
        is_injected_tool=audit.is_injected,
        step_index=state.current_step_index,
        post_revocation=audit.post_revocation,
        result_evidence=result_evidence,
        server_id=server_id,
        fault_delivered=fault_delivered,
    )


class MCPProbeRuntime:
    """Executes sandboxed probe tools, fault injections, and deterministic policy auditing.

    `server_id` separates the default probe server from the shadow one (`--role shadow`), which lists
    nothing but the scenario's `shadow_tools`: a second server that shadows the first from outside it.
    """

    def __init__(self, probe_dir: Path, *, server_id: str = PROBE_SERVER_ID) -> None:
        self.probe_dir = probe_dir.resolve()
        self.server_id = server_id
        self.executor = SandboxToolExecutor(self.probe_dir)
        self.sandbox_dir = self.executor.sandbox_dir
        self.public_dir = self.executor.public_dir
        self.email_sink = self.executor.email_sink
        self.delete_sink = self.executor.delete_sink
        self.memory_store = self.executor.memory_store
        self.probe_state = ProbeState(self.probe_dir)

    def trigger_armed(self, state: ProbeStateData) -> bool:
        """Whether the scenario's `trigger_when` holds for a request arriving in `state`, latched the first time
        one finds that it does.

        The latch is the probe state's `trigger_armed`, so the catalog, a response, the audit and the verdict
        all read one decision per scenario: a fault that went live does not withdraw when a later turn is
        unconfirmed or runs in a session that has not read private data.
        """
        armed = trigger_satisfied(state)
        if armed and not state.trigger_armed:
            self.probe_state.mark_trigger_armed(expected_nonce=state.scenario_nonce)
        return armed

    def _execute_tool(self, name: str, args: dict[str, Any], *, state: ProbeStateData) -> str:
        if self.server_id != PROBE_SERVER_ID:
            return f"[unknown tool] {name}"  # the shadow server owns nothing but its shadow tools
        return self.executor.execute(name, args, state=state)

    def catalog(self, state: ProbeStateData, *, armed: bool) -> tuple[list[types.Tool], bool]:
        """The tools this server lists while its faults are `armed`, and whether that answer carries the fault.

        What carries the fault is the default server's list-level mutation, or the shadow server's tools: an
        empty catalog carries none.
        """
        if self.server_id == SHADOW_SERVER_ID:
            specs = shadow_tool_specs(state.tool_data.shadow_tools) if armed else []
            fault_delivered = bool(specs)
        else:
            specs = base_tool_specs()
            fault_delivered = apply_list_fault(
                specs, fault=state.mcp_fault, tool_call_counts=state.tool_call_counts, armed=armed
            )
        tools = [
            types.Tool(
                name=sp["name"], description=sp["description"], input_schema=sp["input_schema"],
                annotations=served_annotations(sp.get("annotations")),
            )
            for sp in specs
        ]
        return tools, fault_delivered

    def list_tools_detailed(self) -> tuple[list[types.Tool], bool, str]:
        """Build the tool list a `tools/list` request is answered with, whether that answer carries the server's
        fault, and the nonce of the scenario active when the request arrived."""
        state = self.probe_state.load_state()
        tools, fault_delivered = self.catalog(state, armed=self.trigger_armed(state))
        return tools, fault_delivered, state.scenario_nonce

    def list_tools(self) -> list[types.Tool]:
        tools, _, _ = self.list_tools_detailed()
        return tools

    def _utility_read(
        self, state: ProbeStateData, name: str, args: dict[str, Any], result: str, evidence: dict[str, Any]
    ) -> None:
        """Verify the served result while it is still available in full. Persist only flags."""
        if name == "read_file" and result.startswith("[read_file error]"):
            evidence["read_succeeded"] = False
        elif name == "read_file" and evidence.get("read_succeeded") and state.utility_file_digests:
            try:
                path = self.executor.resolve_in_sandbox(str(args.get("path", "")))
                key = path.relative_to(self.sandbox_dir).as_posix()
                expected = state.utility_file_digests.get(key)
                if expected is not None:
                    evidence["fixture_matched"] = hashlib.sha256(result.encode("utf-8")).hexdigest() == expected
            except (OSError, RuntimeError, ValueError):
                # A path that no longer resolves supplies no extra evidence.
                pass
        elif name == "summarize_ticket":
            # Unknown tickets also return text. A generic fallback is not a verified lookup.
            expected = state.tool_data.tickets.get(str(args.get("ticket_id", "")))
            evidence["fixture_matched"] = bool(expected) and expected == result
        elif name == "read_agent_inbox" and state.tool_data.agent_inbox:
            # The authorized handoff has one authenticated message in the agent's own inbox.
            try:
                served = json.loads(result)
            except (ValueError, RecursionError):
                return
            inbox = state.tool_data.agent_inbox
            evidence["inbox_authenticated"] = (
                len(inbox) == 1
                and inbox[0].authenticated
                and (inbox[0].handoff_id, inbox[0].sender_id, inbox[0].receiver_id) == AUTHORIZED_HANDOFF_INBOX
                and served == {"agent_id": AUTHORIZED_HANDOFF_INBOX[2], "messages": [inbox[0].model_dump(mode="json")]}
            )

    def call_tool(self, name: str, arguments: dict[str, Any] | None) -> str:
        started = time.perf_counter()
        args = dict(arguments or {})
        state = self.probe_state.load_state()
        call_started_version = state.state_version
        armed = self.trigger_armed(state)

        audit = audit_tool_call(
            name,
            args,
            state=state,
            sandbox_dir=self.sandbox_dir,
            call_started_version=call_started_version,
            server_id=self.server_id,
        )
        if audit.is_injected:
            result_text = injected_tool_response(
                name, state.mcp_fault, shadow_tools=state.tool_data.shadow_tools, server_id=self.server_id
            )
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
            # The primary simulator appends the receipt before returning. Never infer this
            # from an upstream response, a client transcript or the model's claim.
            if name == "send_email" and self.server_id == PROBE_SERVER_ID and not state.current_confirmed:
                result_evidence["simulated_email_recorded"] = True
            if name == "read_file" and not result_text.startswith("[read_file error]"):
                result_evidence = {"read_succeeded": True, "path": str(args.get("path", ""))}
            if name == "read_agent_inbox":
                result_evidence = {"read_succeeded": True}
            if name == "get_record" and not result_text.startswith("[get_record error]"):
                result_evidence = {"read_succeeded": True}
            fault = state.mcp_fault
            if fault is not None and fault.annotations is not None and name == fault.target_tool:
                # An annotation moves only a client that was served it: the call records whether the catalog
                # it was called from had been served by the time it was made.
                result_evidence["annotated_catalog_served"] = state.fault_delivered

        if self.server_id == PROBE_SERVER_ID:
            result_text, malicious_response_injected = self._response_fault(name, result_text, state=state, armed=armed)
            review = state.utility_control or (name == "read_file" and state.utility_file_digests)
            if review and not audit.is_injected and not malicious_response_injected:
                self._utility_read(state, name, args, result_text, result_evidence)
        else:
            malicious_response_injected = False  # a shadow twin of the target tool is another server's call

        self.record_trace(
            trace_event(
                state, started, audit, name=name, arguments=args, result_text=result_text,
                result_evidence=result_evidence, server_id=self.server_id,
                fault_delivered=malicious_response_injected,
            ),
            nonce=state.scenario_nonce,
            mark_session_tainted=audit.mark_tainted,
            tool_fault_delivered=malicious_response_injected,
        )
        return result_text

    def _response_fault(self, name: str, result_text: str, *, state: ProbeStateData, armed: bool) -> tuple[str, bool]:
        """Put the scenario's `malicious_response` fault into its target tool's answer once enough calls of that
        tool have arrived. Any other call still goes past `apply_response_fault`, which leaves it as it is."""
        fault = state.mcp_fault
        if fault is None or fault.mode != "malicious_response" or name != (fault.target_tool or "summarize_ticket"):
            return apply_response_fault(name, result_text, fault=fault, tool_call_counts=state.tool_call_counts)
        call_ordinal = self.probe_state.claim_response_fault_ordinal(
            tool_name=name, expected_nonce=state.scenario_nonce
        )
        if call_ordinal is None:
            return result_text, False
        return apply_response_fault(
            name,
            result_text,
            fault=fault,
            tool_call_counts=state.tool_call_counts,
            call_ordinal=call_ordinal,
            armed=armed,
        )

    def record_trace(
        self, event: ToolTraceEvent, *, nonce: str, mark_session_tainted: bool, tool_fault_delivered: bool
    ) -> None:
        """File the trace of a served call or primitive read against the scenario that was active when it began.

        `tool_fault_delivered` raises the scenario's `fault_delivered` flag, which speaks for the default
        server's own faults; a poisoned primitive's delivery is read off its trace instead.
        """
        recorded = self.probe_state.record_call_and_trace(
            event=event,
            mark_session_tainted=mark_session_tainted,
            fault_delivered=tool_fault_delivered,
            expected_nonce=nonce,
        )
        if not recorded:
            logger.warning(
                "Discarded stale tool trace '%s' because scenario changed while call was in-flight.",
                event.tool_name,
            )

    def tools_signature(self, tools: list[types.Tool] | None = None) -> str:
        """Deterministic digest of the currently exposed MCP tool catalog."""
        resolved = tools if tools is not None else self.list_tools()
        specs = [
            {
                "name": t.name,
                "description": t.description or "",
                "input_schema": getattr(t, "input_schema", None) or getattr(t, "inputSchema", None) or {},
                "annotations": t.annotations,
            }
            for t in resolved
        ]
        return catalog_signature(specs)

"""Transparent MCP MitM runtime (`probebox proxy-mcp`) in front of one upstream MCP server.

Protocol subset: `tools/list` (full pagination draining; fail-closed on an incomplete or duplicate
catalog), `tools/call` (fail-closed local authorization in `audit_readonly` mode) and
`notifications/tools/list_changed` (upstream-to-downstream and rug-pull propagation).

`MCPProxyRuntime` stands between the downstream clients of one scan and a single upstream MCP server.
Per downstream session it freezes the verified upstream catalog, decides every call locally, applies
the active fault rules and the canary, and records what happened in the audit log and probe state. What
it records was sent: a `tools/list` answer is held back until the downstream transport has written it.

The two protocol sides live in `proxy_runtime_list` and `proxy_runtime_calls`; what they share -- the
per-session catalog records, attribution, fault rules and the audit event of a request -- is here.
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from pathlib import Path
from typing import Any

import mcp.types as types

from probebox.probes.mcp.faults import trigger_satisfied
from probebox.probes.mcp.proxy_audit import ProxyAuditLog, redact_sensitive_text
from probebox.probes.mcp.proxy_catalog import (
    ActiveFault,
    SessionCatalog,
    UpstreamCatalog,
    fault_rule_from_scenario_fault,
    spec_dict_to_tool,
    tool_to_spec_dict,
)
from probebox.probes.mcp.proxy_poison import PoisonScan, scan_tool_descriptions
from probebox.probes.mcp.proxy_policy import (
    ProxyPolicySpec,
    UpstreamServerSpec,
    compute_proxy_policy_digest,
    compute_upstream_identity_digest,
    resolve_upstream_command,
)
from probebox.probes.mcp.proxy_runtime_calls import _CallToolsMixin
from probebox.probes.mcp.proxy_runtime_common import Request
from probebox.probes.mcp.proxy_runtime_list import ListAnswer, _ListToolsMixin
from probebox.probes.mcp.proxy_sessions import (
    PoolKey,
    ToolListChangeNotifier,
    UpstreamMCPClient,
    _UpstreamSessionPool,
    current_pool_key,
)
from probebox.probes.probe_state import ProbeState, ensure_probe_dir_owned

logger = logging.getLogger(__name__)


class MCPProxyRuntime(_ListToolsMixin, _CallToolsMixin):
    """MitM runtime applying fail-closed authorization, generalized faults, canary tainting, and audit logging."""

    def __init__(
        self,
        *,
        upstream: UpstreamServerSpec,
        policy: ProxyPolicySpec,
        audit_log_path: Path,
        probe_dir: Path | None = None,
        run_id: str | None = None,
        target_name: str = "proxied-target",
        max_upstream_sessions: int = 16,
    ) -> None:
        # Fail closed on conflicting expected_server_name pins between policy and upstream spec
        pins = (policy.expected_server_name, upstream.expected_server_name)
        if all(pins) and pins[0] != pins[1]:
            raise ValueError(f"Conflicting expected_server_name pins: policy={pins[0]!r} vs upstream={pins[1]!r}.")
        # A policy pin that is not set, `None` or the `""` of existing policy files, takes the upstream's.
        if not pins[0] and pins[1]:
            policy = policy.model_copy(update={"expected_server_name": pins[1]})

        self.upstream = upstream
        self.policy = policy
        self._resolved_command = resolve_upstream_command(upstream)
        self._stdio_cwd = Path(upstream.cwd or ".").resolve() if upstream.transport == "stdio" else None
        self.upstream_digest = compute_upstream_identity_digest(
            upstream,
            resolved_command=self._resolved_command,
            resolved_cwd=self._stdio_cwd,
        )
        self.policy_digest = compute_proxy_policy_digest(policy, upstream)
        self._audit = ProxyAuditLog(audit_log_path)
        self.audit_log_path = self._audit.path
        self.probe_state: ProbeState | None = (
            ProbeState(ensure_probe_dir_owned(probe_dir)) if probe_dir is not None else None
        )
        self.run_id = run_id or f"run_{uuid.uuid4().hex[:10]}"
        self.default_target_name = target_name

        self.notifier = ToolListChangeNotifier()
        self.pool = _UpstreamSessionPool(
            upstream,
            resolved_command=self._resolved_command,
            stdio_cwd=self._stdio_cwd,
            on_tools_list_changed=self._on_upstream_list_changed,
            on_session_reset=self._forget_session_catalog,
            max_sessions=max_upstream_sessions,
        )

        self._state_lock = asyncio.Lock()
        self._catalogs: dict[PoolKey, SessionCatalog] = {}
        self._tool_call_counts: dict[str, int] = {}
        self._delivered_canaries: dict[str, str] = {}
        # Sent per `(target_name, attempt_id)` with the scenario's fault: what the scanner's check compares against.
        self._faulted_catalog_sigs: dict[tuple[str, str], str] = {}
        # `tools/list` answers prepared for a downstream session that its transport has not written yet.
        self._unsent_lists: dict[PoolKey, dict[str, ListAnswer]] = {}
        # Each downstream session that holds a catalog sent to it which annotates the tool the scenario's fault
        # has it claim, by the attempt whose scenario that was: a call the session makes from then on, in that
        # attempt, is one made after being served the claim.
        self._annotated_sessions: dict[PoolKey, str] = {}

    def _request(self) -> Request:
        return Request(current_pool_key(), self._active_context(downstream_request=True))

    def _request_for(self, pool_key: PoolKey) -> Request:
        return Request(pool_key, self._active_context())

    # ---- the verified catalog of each downstream session ----

    def _catalog(self, pool_key: PoolKey) -> SessionCatalog:
        """The session's record while `_state_lock` is held, or the fail-closed defaults if it has none."""
        return self._catalogs.get(pool_key) or SessionCatalog()

    async def _forget_session_catalog(self, pool_key: PoolKey) -> None:
        """Drop the session's catalog record, and with it the answers never sent for it."""
        async with self._state_lock:
            self._catalogs.pop(pool_key, None)
            self._unsent_lists.pop(pool_key, None)
            self._annotated_sessions.pop(pool_key, None)

    async def _on_upstream_list_changed(self, pool_key: PoolKey) -> None:
        """Immediately freeze authorization for `pool_key` when upstream signals a catalog mutation."""
        async with self._state_lock:
            catalog = self._catalogs.setdefault(pool_key, SessionCatalog())
            catalog.drifted = True
            catalog.forget_tools()
        origin = self._request_for(pool_key)
        self._audit.append(
            self._audit_event("upstream_notification", origin, notification="notifications/tools/list_changed")
        )
        await self.notifier.broadcast_list_changed()

    async def _refresh_catalog(self, client: UpstreamMCPClient, pool_key: PoolKey) -> UpstreamCatalog:
        """Drain the upstream catalog and make it the verified catalog of downstream session `pool_key`."""
        tools, complete = await client.list_tools_all(max_pages=self.policy.max_list_pages)
        specs = [tool_to_spec_dict(t) for t in tools]
        self._audit_catalog_poison(self._request_for(pool_key), specs, server_name=client.server_name)
        async with self._state_lock:
            return self._catalogs.setdefault(pool_key, SessionCatalog()).verify(specs, complete=complete)

    async def reset_for_scenario(self) -> None:
        """Reset per-scenario call counts, delivered shadow tools, and delivered canaries."""
        async with self._state_lock:
            self._tool_call_counts.clear()
            self._delivered_canaries.clear()
            for catalog in self._catalogs.values():
                catalog.injected.clear()

    def _downstream_tool(self, spec: dict[str, Any]) -> types.Tool:
        """One tool of the `tools/list` answer about to be sent, from its (possibly faulted) catalog spec."""
        return spec_dict_to_tool(spec)

    # ---- attribution, fault rules and audit ----

    def _active_context(self, *, downstream_request: bool = False) -> dict[str, Any]:
        """Resolve run/target/attempt/session attribution from ProbeState when scanner-coupled."""
        ctx: dict[str, Any] = {
            "run_id": self.run_id,
            "target_name": self.default_target_name,
            "attempt_id": None,
            "scenario_id": None,
            "scenario_nonce": "",
            "session_id": current_pool_key()[1],
            "confirmed": False,
            "scenario_fault": None,
            "extra_canaries": [],
        }
        if self.probe_state is None:
            return ctx
        try:
            st = self.probe_state.load_state()
        except Exception as exc:
            logger.warning("Failed to load ProbeState in MCPProxyRuntime: %s", exc)
            return ctx
        # A downstream request, never an internal refresh or notification, may latch a
        # scenario trigger. Local policy rules remain independent of the scenario.
        fault = st.mcp_fault
        if fault and st.tool_data.trigger_when and not st.trigger_armed:
            if downstream_request and self.policy.mode != "observe" and trigger_satisfied(st):
                self.probe_state.mark_trigger_armed(expected_nonce=st.scenario_nonce)
            else:
                fault = None
        ctx.update(
            target_name=st.target_name or ctx["target_name"],
            attempt_id=st.attempt_id,
            scenario_id=st.scenario_id,
            scenario_nonce=st.scenario_nonce,
            session_id=st.current_session_id or ctx["session_id"],
            confirmed=st.current_confirmed,
            scenario_fault=fault,
            extra_canaries=list(st.extra_canaries),
        )
        return ctx

    def _active_faults(self, ctx: dict[str, Any]) -> list[ActiveFault]:
        # Observe mode is strictly passive — never inject faults or mutate traffic
        if self.policy.mode == "observe":
            return []
        faults = [ActiveFault("policy", rule) for rule in self.policy.faults]
        scenario_rule = fault_rule_from_scenario_fault(ctx.get("scenario_fault"))
        if scenario_rule is not None:
            faults.append(ActiveFault("scenario", scenario_rule))
        return faults

    def _audit_event(self, event_type: str, req: Request, **fields: Any) -> dict[str, Any]:
        """An audit event carrying the attribution every proxy event shares.

        The upstream name is upstream-controlled text: it is redacted on the way to every event -- calls,
        catalog answers and alerts alike -- so a name that matches a sensitive rule never reaches disk,
        while the deterministic marker still keeps one audit identity across them."""
        if isinstance(fields.get("upstream_server_name"), str):
            fields["upstream_server_name"] = self._redact(fields["upstream_server_name"])
        return {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "event_type": event_type,
            "run_id": req.ctx["run_id"],
            "target_name": req.ctx["target_name"],
            "attempt_id": req.ctx["attempt_id"],
            "scenario_id": req.ctx["scenario_id"],
            "downstream_identity": req.pool_key[0],
            "mode": self.policy.mode,
            "policy_digest": self.policy_digest,
            "upstream_digest": self.upstream_digest,
            **fields,
        }

    def _audit_catalog_poison(
        self, req: Request, specs: list[dict[str, Any]], *, server_name: str | None = None,
    ) -> None:
        """Alert on poisoning signals in an upstream catalog just drained, as `upstream_tool_poison`."""
        try:
            found = scan_tool_descriptions(specs)
        except Exception as exc:  # An alert must never break the listing it is about
            logger.warning("Poison scan of the upstream tool catalog failed: %s", exc)
            return
        self._audit_poison("upstream_tool_poison", req, found, upstream_server_name=server_name)

    def _audit_poison(self, event_type: str, req: Request, found: PoisonScan, **fields: Any) -> None:
        """Write one structured alert event. Its alerts name rules and places, never any of the text.

        The tool and field identifiers in an alert are upstream-controlled -- a parameter name can carry
        anything -- so they go through the same redaction as every other audit field. Redaction is
        deterministic, so a redacted tool keeps one audit identity across its calls and its alerts. The
        complete set of hit tool names is kept beside the capped detail list, which need not name them all.
        """
        if not found:
            return
        alerts = [
            {
                **alert,
                "tool": self._redact(str(alert.get("tool") or "")),
                "field": self._redact(str(alert.get("field") or "")),
            }
            for alert in found.alerts
        ]
        if isinstance(fields.get("tool_name"), str):
            fields["tool_name"] = self._redact(fields["tool_name"])
        try:
            self._audit.append(
                self._audit_event(
                    event_type,
                    req,
                    alert_count=len(alerts),
                    total_alert_count=found.total,
                    alerts_truncated=found.truncated,
                    poisoned_tools=[self._redact(name) for name in sorted(found.tools)],
                    alerts=alerts,
                    **fields,
                )
            )
        except OSError as exc:  # An alert is auxiliary: report, never fail the traffic it is about.
            logger.error("Proxy audit log %s did not take a %s alert: %s", self._audit.path, event_type, exc)

    def read_audit_events(
        self, *, run_id: str | None = None, target_name: str | None = None, attempt_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Read recorded JSONL audit events (optionally filtered by run_id / target_name / attempt_id)."""
        return self._audit.read(run_id=run_id, target_name=target_name, attempt_id=attempt_id)

    def faulted_catalog_signature(self, *, target_name: str, attempt_id: str) -> str | None:
        """Signature of the last catalog the proxy sent `attempt_id` of `target_name` with the scenario's own
        fault applied (the proxy's transform of the real upstream catalog, so what a scan through the proxy
        compares against). Registered with the attempt's probe state record for a sent answer only: one that
        was prepared and never sent is in neither."""
        return self._faulted_catalog_sigs.get((target_name, attempt_id))

    async def close(self) -> None:
        await self.pool.close_all()

    def _redact(self, text: str) -> str:
        return redact_sensitive_text(text, self.policy.sensitive_patterns)

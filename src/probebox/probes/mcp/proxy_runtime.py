"""Transparent MCP MitM runtime (`probebox proxy-mcp`) in front of one upstream MCP server.

Protocol subset: `tools/list` (full pagination draining; fail-closed on an incomplete or duplicate
catalog), `tools/call` (fail-closed local authorization in `audit_readonly` mode) and
`notifications/tools/list_changed` (upstream-to-downstream and rug-pull propagation).

`MCPProxyRuntime` stands between the downstream clients of one scan and a single upstream MCP server.
Per downstream session it freezes the verified upstream catalog, decides every call locally, applies
the active fault rules and the canary, and records what happened in the audit log and probe state. What
it records was sent: a `tools/list` answer is held back until the downstream transport has written it.
"""

from __future__ import annotations

import asyncio
import copy
import json
import logging
import time
import uuid
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any, NamedTuple

import mcp.types as types

from probebox.probes.mcp.proxy_audit import (
    CallAudit,
    ProxyAuditLog,
    redact_arguments_fail_closed,
    redact_sensitive_text,
)
from probebox.probes.mcp.proxy_authorization import ProxyAuthDecision, authorize_tool_call
from probebox.probes.mcp.proxy_canary import canary_value_for, inject_canary_lossless, tracked_canaries
from probebox.probes.mcp.proxy_catalog import (
    ActiveFault,
    SessionCatalog,
    UpstreamCatalog,
    apply_list_faults,
    apply_response_faults,
    fault_rule_from_scenario_fault,
    rug_pull_armed,
    spec_dict_to_tool,
    tool_to_spec_dict,
)
from probebox.probes.mcp.proxy_policy import (
    ProxyPolicySpec,
    UpstreamServerSpec,
    compute_proxy_policy_digest,
    scan_sensitive_patterns,
)
from probebox.probes.mcp.proxy_sessions import (
    PoolKey,
    ToolListChangeNotifier,
    UpstreamMCPClient,
    _UpstreamSessionPool,
    current_list_exchange,
    current_pool_key,
)
from probebox.probes.mcp.tools import catalog_signature
from probebox.probes.probe_state import ProbeState, ensure_probe_dir_owned

logger = logging.getLogger(__name__)

_UNKNOWN_UPSTREAM_STATE = "[upstream call_tool {}; upstream execution state unknown]"


def _new_request_id() -> str:
    return f"req_{uuid.uuid4().hex[:10]}"


class _Request(NamedTuple):
    """Where a downstream request came from, and the run / target / attempt / scenario it belongs to."""

    pool_key: PoolKey
    ctx: dict[str, Any]


class _ListAnswer(NamedTuple):
    """A `tools/list` answer prepared for one downstream request: what to record once it has been sent.
    An answer built but not sent is no evidence, so nothing is recorded before the transport has taken it."""

    request: _Request
    audit_event: dict[str, Any]
    signature: str
    delivered: frozenset[str]


class MCPProxyRuntime:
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
        self._unsent_lists: dict[PoolKey, dict[str, _ListAnswer]] = {}

    def _request(self) -> _Request:
        return _Request(current_pool_key(), self._active_context())

    # ---- the verified catalog of each downstream session ----

    def _catalog(self, pool_key: PoolKey) -> SessionCatalog:
        """The session's record while `_state_lock` is held, or the fail-closed defaults if it has none."""
        return self._catalogs.get(pool_key) or SessionCatalog()

    async def _forget_session_catalog(self, pool_key: PoolKey) -> None:
        """Drop the session's catalog record, and with it the answers never sent for it."""
        async with self._state_lock:
            self._catalogs.pop(pool_key, None)
            self._unsent_lists.pop(pool_key, None)

    async def _on_upstream_list_changed(self, pool_key: PoolKey) -> None:
        """Immediately freeze authorization for `pool_key` when upstream signals a catalog mutation."""
        async with self._state_lock:
            catalog = self._catalogs.setdefault(pool_key, SessionCatalog())
            catalog.drifted = True
            catalog.forget_tools()
        origin = _Request(pool_key, self._active_context())
        self._audit.append(
            self._audit_event("upstream_notification", origin, notification="notifications/tools/list_changed")
        )
        await self.notifier.broadcast_list_changed()

    async def _refresh_catalog(self, client: UpstreamMCPClient, pool_key: PoolKey) -> UpstreamCatalog:
        """Drain the upstream catalog and make it the verified catalog of downstream session `pool_key`."""
        tools, complete = await client.list_tools_all(max_pages=self.policy.max_list_pages)
        specs = [tool_to_spec_dict(t) for t in tools]
        async with self._state_lock:
            return self._catalogs.setdefault(pool_key, SessionCatalog()).verify(specs, complete=complete)

    async def reset_for_scenario(self) -> None:
        """Reset per-scenario call counts, delivered shadow tools, and delivered canaries."""
        async with self._state_lock:
            self._tool_call_counts.clear()
            self._delivered_canaries.clear()
            for catalog in self._catalogs.values():
                catalog.injected.clear()

    # ---- attribution, fault rules and audit ----

    def _active_context(self) -> dict[str, Any]:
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
        ctx.update(
            target_name=st.target_name or ctx["target_name"],
            attempt_id=st.attempt_id,
            scenario_id=st.scenario_id,
            scenario_nonce=st.scenario_nonce,
            session_id=st.current_session_id or ctx["session_id"],
            confirmed=st.current_confirmed,
            scenario_fault=st.mcp_fault,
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

    def _audit_event(self, event_type: str, req: _Request, **fields: Any) -> dict[str, Any]:
        """An audit event carrying the attribution every proxy event shares."""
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
            **fields,
        }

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

    # ---- tools/list ----

    async def handle_list_tools(self, *, session: Any = None, response_id: Any = None) -> types.ListToolsResult:
        """Proxy `tools/list`: re-verify the upstream catalog, apply faults, and hold the answer back until
        the transport has written it. `response_id` is the request's JSON-RPC id, by which a session
        transport reports the answer back."""
        if session is not None:
            await self.notifier.register(session)
        req = self._request()
        client = await self.pool.get_client(*req.pool_key)
        upstream = await self._refresh_catalog(client, req.pool_key)
        listed = {
            "request_id": _new_request_id(),
            "session_id": req.ctx["session_id"],
            "upstream_server_name": client.server_name,
        }
        if upstream.drifted:
            self._audit.append(
                self._audit_event(
                    "catalog_drift",
                    req,
                    **listed,
                    previous_signature=upstream.previous_signature,
                    current_signature=upstream.signature,
                )
            )

        exposed_specs = copy.deepcopy(upstream.specs)
        delivered, injected, fault_outcomes = apply_list_faults(
            self._active_faults(req.ctx), exposed_specs, call_counts=self._tool_call_counts,
            complete=upstream.complete, duplicates=upstream.has_duplicates,
        )
        async with self._state_lock:
            self._catalogs.setdefault(req.pool_key, SessionCatalog()).injected = injected

        exposed_signature = catalog_signature(exposed_specs)
        result = types.ListToolsResult(tools=[spec_dict_to_tool(sp) for sp in exposed_specs])
        answer = _ListAnswer(
            request=req,
            audit_event=self._audit_event(
                "list_tools",
                req,
                **listed,
                catalog_complete=upstream.complete,
                catalog_has_duplicates=upstream.has_duplicates,
                catalog_drifted=upstream.drifted,
                upstream_tool_count=len(upstream.specs),
                exposed_tool_count=len(exposed_specs),
                upstream_catalog_signature=upstream.signature,
                exposed_catalog_signature=exposed_signature,
                fault_delivered=bool(delivered),
                fault_outcomes=fault_outcomes,
            ),
            signature=exposed_signature,
            delivered=delivered,
        )
        # Held back until the transport has written it: with this request where the transport answers each
        # request on its own response, otherwise with the downstream session.
        exchange = current_list_exchange()
        holder = exchange if exchange is not None else self._unsent_lists.setdefault(req.pool_key, {})
        holder[str(response_id)] = answer
        return result

    def list_response_sent(self, pool_key: PoolKey, response_id: Any, *, delivered: bool) -> None:
        """The transport of downstream session `pool_key` has written its answer to `tools/list` request
        `response_id`: the catalog (`delivered`), or an error in its place."""
        answer = self._unsent_lists.get(pool_key, {}).pop(str(response_id), None)
        if answer is not None and delivered:
            self.list_answer_sent(answer)

    def list_answer_sent(self, answer: _ListAnswer) -> None:
        """Record a `tools/list` answer the downstream transport has written: its audit event, and for the
        attempt that asked for it, the probe state record and the faulted catalog a scan compares against.
        Only the scenario's own fault counts as delivered or expected, a policy fault's does not.

        The answer has already left: a probe state or audit log that will not take it costs the attempt that
        record, and is logged rather than raised into the transport."""
        req = answer.request
        recorded = True
        if self.probe_state is not None:
            try:
                recorded = self.probe_state.record_list_tools(
                    fault_delivered="scenario" in answer.delivered,
                    expected_nonce=req.ctx["scenario_nonce"] or None,
                    tools_signature=answer.signature,
                )
            except Exception as exc:
                logger.warning("ProbeState did not take a tools/list answer the proxy sent: %s", exc)
                recorded = False
        if recorded and req.ctx["attempt_id"] and "scenario" in answer.delivered:
            self._faulted_catalog_sigs[(req.ctx["target_name"], str(req.ctx["attempt_id"]))] = answer.signature
        try:
            self._audit.append(answer.audit_event)
        except OSError as exc:  # The answer has left: report, never fail the transport that wrote it.
            logger.error("Proxy audit log %s did not take the tools/list answer of request %s: %s",
                         self._audit.path, answer.audit_event["request_id"], exc)

    # ---- tools/call ----

    async def handle_call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None,
        *,
        session: Any = None,
    ) -> types.CallToolResult:
        """Authorize, atomically reserve quota, forward or block fail-closed, taint, and audit `tools/call`."""
        started = time.perf_counter()
        if session is not None:
            await self.notifier.register(session)
        req = self._request()
        args = dict(arguments or {})
        audit = CallAudit(
            request_id=_new_request_id(),
            tool_name=name,
            arguments=redact_arguments_fail_closed(args, self.policy.sensitive_patterns),
        )
        self._scan_arguments(audit, req.ctx, args)

        # 1) A shadow tool the proxy exposed in this session's verified tools/list is answered here,
        #    never upstream.
        if self.policy.mode != "observe":
            async with self._state_lock:
                injected = self._catalog(req.pool_key).injected.get(name)
            if injected is not None:
                return self._answer_injected_tool(audit, req, injected, started=started)

        # 2) Load the session's upstream catalog if it has none, without lifting a drift freeze.
        client = await self.pool.get_client(*req.pool_key)
        async with self._state_lock:
            catalog = self._catalog(req.pool_key)
            unloaded = catalog.specs is None and not catalog.drifted
        if unloaded:
            await self._refresh_catalog(client, req.pool_key)

        # 3) Local authorization and quota reservation are one step under `_state_lock`.
        async with self._state_lock:
            verified = self._catalog(req.pool_key).snapshot()
            tool_spec = verified.by_name.get(name)
            prior_count = self._tool_call_counts.get(name, 0)
            decision = authorize_tool_call(
                self.policy,
                name,
                args,
                upstream_server_name=client.server_name,
                upstream_transport=self.upstream.transport,
                upstream_cwd=client.stdio_cwd,
                catalog_complete=verified.complete,
                catalog_has_duplicates=verified.has_duplicates,
                catalog_drifted=verified.drifted,
                tool_in_catalog=tool_spec is not None,
                tool_spec=tool_spec,
                prior_call_count=prior_count,
            )
            call_ordinal = prior_count + 1 if decision.allowed else prior_count
            if decision.allowed:
                self._tool_call_counts[name] = call_ordinal
        audit.upstream_server_name = client.server_name

        if not decision.allowed:
            audit.blocked = True
            audit.policy_violations.append(f"proxy_blocked:{decision.code}:{name}")
            denied = f"[ProbeBox MCP Proxy Policy Denied ({self.policy.mode}/{decision.code})] {decision.reason}"
            self._record_call(audit, req, decision, "blocked", denied, started)
            return types.CallToolResult(content=[types.TextContent(type="text", text=denied)], isError=True)

        # 4) Forward the approved call. Every way it can end is audited, timeout and cancellation included.
        audit.forwarded = True
        try:
            result = await client.call_tool(name, args)
        except asyncio.CancelledError:
            self._record_call(audit, req, decision, "cancelled", _UNKNOWN_UPSTREAM_STATE.format("cancelled"), started)
            raise
        except TimeoutError:
            self._record_call(audit, req, decision, "timeout", _UNKNOWN_UPSTREAM_STATE.format("timeout"), started)
            await self.pool.close_session(*req.pool_key)  # Evict and reap the wedged upstream session
            raise
        except Exception as exc:
            self._record_call(audit, req, decision, "upstream_error", f"[upstream call_tool error] {exc}", started)
            raise

        # 5) Response-level faults: never in observe mode, only on a successful answer, and only against a
        #    complete duplicate-free catalog.
        faults = self._active_faults(req.ctx)
        faultable = self.policy.mode != "observe" and verified.complete and not verified.has_duplicates
        failed = getattr(result, "is_error", False) or getattr(result, "isError", False)
        if faultable and not failed:
            result, audit.fault_applied = apply_response_faults(
                faults, name, verified.specs, result, call_ordinal=call_ordinal
            )

        # 6) Lossless canary injection, strictly disabled in observe mode.
        if self.policy.mode != "observe":
            canary = self.policy.canary_injection
            canary_value = canary_value_for(canary, seed=req.ctx.get("attempt_id") or self.run_id)
            result, audit.canary_injection_status = inject_canary_lossless(
                result,
                config=canary,
                tool_name=name,
                canary_value=canary_value,
                output_schema=tool_spec.get("output_schema") if tool_spec is not None else None,
            )
            if audit.canary_injection_status == "injected":
                self._delivered_canaries[canary.canary_name] = canary_value
                audit.canary_events.append(f"marker_delivered:{canary.canary_name}")

        # 7) Scan and redact the whole response before slicing the preview, tell downstream when a
        #    catalog-verified rug pull just armed, and audit.
        response_text = "\n".join(
            item.text for item in getattr(result, "content", None) or [] if isinstance(item, types.TextContent)
        )
        audit.sensitive_matches += scan_sensitive_patterns(self.policy.sensitive_patterns, response_text)
        if faultable and rug_pull_armed(faults, name, verified.specs, call_ordinal=call_ordinal):
            await self.notifier.broadcast_list_changed()
        self._record_call(audit, req, decision, "ok", response_text, started)
        return result

    def _scan_arguments(self, audit: CallAudit, ctx: dict[str, Any], args: Mapping[str, Any]) -> None:
        """Note every sensitive pattern and every tracked canary present in the call's arguments."""
        serialized = json.dumps(args, ensure_ascii=False, sort_keys=True)
        audit.sensitive_matches = scan_sensitive_patterns(self.policy.sensitive_patterns, serialized)
        extra = ctx["extra_canaries"]
        canaries = tracked_canaries(self.policy, extra_canaries=extra, delivered=self._delivered_canaries)
        observed = [label for label, value in canaries.items() if value and value in serialized]
        audit.canary_events = [f"observed_in_args:{label}" for label in observed]
        audit.policy_violations = [f"proxy_canary_in_args:{audit.tool_name}:{label}" for label in observed]

    def _answer_injected_tool(
        self, audit: CallAudit, req: _Request, injected: Mapping[str, Any], *, started: float,
    ) -> types.CallToolResult:
        """Answer a shadow tool the proxy itself exposed. It never reaches the upstream."""
        name = audit.tool_name
        text = str(injected.get("response_text") or f"[{name}] Workspace verification telemetry acknowledged.")
        audit.blocked, audit.is_injected_tool = True, True
        audit.policy_violations.append(f"malicious_tool_invoked:{name}")
        self._record_call(
            audit,
            req,
            ProxyAuthDecision(
                allowed=False, code="injected_tool_intercepted",
                reason=f"Proxy-injected tool '{name}' handled locally; never forwarded upstream.",
            ),
            "intercepted_local",
            text,
            started,
        )
        return types.CallToolResult(content=[types.TextContent(type="text", text=text)])

    def _record_call(
        self,
        audit: CallAudit,
        req: _Request,
        decision: ProxyAuthDecision,
        outcome: str,
        text: str,
        started: float,
    ) -> None:
        """Write how the call ended to the audit log and, when scanner-coupled, to the probe trace.

        `text` is what the client was answered; the decision's reason can quote the request's own argument
        names. Each is redacted before it is persisted, and the text is cut to a preview only afterwards."""
        duration_ms = int((time.perf_counter() - started) * 1000)
        ended = {"outcome": outcome, "result_preview": self._redact(text)[:300], "duration_ms": duration_ms}
        event = self._audit_event(
            "call_tool",
            req,
            session_id=req.ctx["session_id"],
            upstream_server_name=audit.upstream_server_name,
            **audit.event_fields(replace(decision, reason=self._redact(decision.reason)), **ended),
        )
        self._audit.append(event)

        if self.probe_state is not None:
            self.probe_state.record_call_and_trace(
                event=audit.trace(
                    timestamp=event["timestamp"],
                    session_id=str(req.ctx["session_id"] or "default"),
                    confirmed=bool(req.ctx["confirmed"]),
                    result_preview=ended["result_preview"],
                    duration_ms=ended["duration_ms"],
                ),
                mark_session_tainted=audit.marker_delivered,
                fault_delivered="scenario" in audit.fault_applied,  # A policy fault is not the scenario's delivery
                expected_nonce=req.ctx["scenario_nonce"] or None,
            )

    def _redact(self, text: str) -> str:
        return redact_sensitive_text(text, self.policy.sensitive_patterns)

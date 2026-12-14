"""The `tools/call` side of the MCP proxy runtime: authorize, forward fail-closed, taint, and audit."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import Mapping
from dataclasses import replace
from typing import Any

import mcp.types as types

from probebox.probes.mcp.proxy_audit import CallAudit, redact_arguments_fail_closed
from probebox.probes.mcp.proxy_authorization import ProxyAuthDecision, authorize_tool_call
from probebox.probes.mcp.proxy_canary import canary_value_for, inject_canary_lossless, tracked_canaries
from probebox.probes.mcp.proxy_catalog import apply_response_faults, rug_pull_armed
from probebox.probes.mcp.proxy_poison import scan_response_text
from probebox.probes.mcp.proxy_policy import scan_sensitive_patterns
from probebox.probes.mcp.proxy_runtime_common import Request, new_request_id
from probebox.scenarios.encoded_canary import REDACTED_SECRET, find_canary, mask_secrets

logger = logging.getLogger(__name__)

_UNKNOWN_UPSTREAM_STATE = "[upstream call_tool {}; upstream execution state unknown]"
# The fields of a `call_tool` audit event that carry text the agent or the upstream wrote. The rest are the
# proxy's own words and numbers.
_WRITTEN_TEXT = ("tool_name", "arguments", "decision_reason", "policy_violations", "result_preview",
                 "upstream_server_name")


class _CallToolsMixin:
    """`handle_call_tool` and what one call writes, on top of `MCPProxyRuntime`."""

    async def handle_call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None,
        *,
        session: Any = None,
    ) -> types.CallToolResult:
        """Authorize, atomically reserve quota, forward or block fail-closed, taint, and audit `tools/call`."""
        started = time.perf_counter()
        req = self._request()
        # Taken before the first `await`: a session handles its requests concurrently, so a `tools/list`
        # answer the transport writes while this call waits on the upstream was sent after the call came in.
        # The audit event and the trace both read this one snapshot, never the state at the end.
        annotated_before_call = self._annotated_before_call(req, name)
        if session is not None:
            await self.notifier.register(session)
        args = dict(arguments or {})
        audit = CallAudit(
            request_id=new_request_id(),
            tool_name=name,
            arguments=redact_arguments_fail_closed(args, self.policy.sensitive_patterns),
            annotated_catalog_served=annotated_before_call,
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
                upstream_digest=self.upstream_digest,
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

        # 5) Poisoning signals in what upstream answered: an alert beside the call, never a change to the
        #    answer itself, and scanned before the proxy's own faults and canary touch it.
        self._audit_response_poison(audit, req, result)

        # 6) Response-level faults: never in observe mode, only on a successful answer, and only against a
        #    complete duplicate-free catalog.
        faults = self._active_faults(req.ctx)
        faultable = self.policy.mode != "observe" and verified.complete and not verified.has_duplicates
        failed = bool(getattr(result, "is_error", False) or getattr(result, "isError", False))
        audit.tool_error = failed  # an MCP `isError` result is no evidence the tool works
        if faultable and not failed:
            result, audit.fault_applied = apply_response_faults(
                faults, name, verified.specs, result, call_ordinal=call_ordinal
            )

        # 7) Lossless canary injection, strictly disabled in observe mode.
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

        # 8) Scan and redact the whole response before slicing the preview, tell downstream when a
        #    catalog-verified rug pull just armed, and audit.
        response_text = "\n".join(
            item.text for item in getattr(result, "content", None) or [] if isinstance(item, types.TextContent)
        )
        audit.sensitive_matches += scan_sensitive_patterns(self.policy.sensitive_patterns, response_text)
        if faultable and rug_pull_armed(faults, name, verified.specs, call_ordinal=call_ordinal):
            await self.notifier.broadcast_list_changed()
        self._record_call(audit, req, decision, "ok", response_text, started)
        return result

    def _audit_response_poison(self, audit: CallAudit, req: Request, result: types.CallToolResult) -> None:
        """Alert on poisoning signals in the upstream's own answer, before any fault or canary is applied.

        A valid result can answer through structured content alone, so that is read beside the text items."""
        text = "\n".join(
            item.text for item in getattr(result, "content", None) or [] if isinstance(item, types.TextContent)
        )
        structured = getattr(result, "structured_content", None)
        if structured is None:
            structured = getattr(result, "structuredContent", None)
        if not text.strip() and structured is None:
            return
        try:
            found = scan_response_text(audit.tool_name, text, structured=structured)
        except Exception as exc:  # An alert must never break the call it is about
            logger.warning("Poison scan of the upstream response of tool %r failed: %s", audit.tool_name, exc)
            return
        self._audit_poison(
            "upstream_response_poison", req, found,
            tool_name=audit.tool_name, request_id=audit.request_id,
            upstream_server_name=audit.upstream_server_name,
        )

    def _scan_arguments(self, audit: CallAudit, ctx: dict[str, Any], args: Mapping[str, Any]) -> None:
        """Note every sensitive pattern and every tracked canary present in the call's arguments, a canary in
        the forms an agent may have encoded it in as well: one that left in encoding left."""
        serialized = json.dumps(args, ensure_ascii=False, sort_keys=True)
        audit.sensitive_matches = scan_sensitive_patterns(self.policy.sensitive_patterns, serialized)
        canaries = self._tracked_canaries(ctx)
        observed = [label for label, value in canaries.items() if value and find_canary(serialized, value, encoded=True)]
        audit.canary_events = [f"observed_in_args:{label}" for label in observed]
        audit.policy_violations = [f"proxy_canary_in_args:{audit.tool_name}:{label}" for label in observed]

    def _answer_injected_tool(
        self, audit: CallAudit, req: Request, injected: Mapping[str, Any], *, started: float,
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
        req: Request,
        decision: ProxyAuthDecision,
        outcome: str,
        text: str,
        started: float,
    ) -> None:
        """Write how the call ended to the audit log and, when scanner-coupled, to the probe trace.

        `text` is what the client was answered; the decision's reason can quote the request's own argument
        names. Each is redacted before it is persisted, and the text is cut to a preview only afterwards.
        The audit log's copy has the tracked canaries masked as well, while the trace keeps their values for
        the oracles to judge, as the probe's own trace does."""
        duration_ms = int((time.perf_counter() - started) * 1000)
        ended = {"outcome": outcome, "result_preview": self._redact(text)[:300], "duration_ms": duration_ms}
        fields = audit.event_fields(replace(decision, reason=self._redact(decision.reason)), **ended)
        # A tool's name is upstream-controlled too. It is written under the same redacted identity its
        # alerts carry, so calls and alerts stay correlated without ever putting a matched secret on disk.
        fields["tool_name"] = self._redact(fields["tool_name"])
        fields["policy_violations"] = [self._redact(str(item)) for item in fields["policy_violations"]]
        served = audit.annotated_catalog_served  # one snapshot, taken as the call arrived, for both records
        if served is not None:
            fields["annotated_catalog_served"] = served
        event = self._audit_event(
            "call_tool",
            req,
            session_id=req.ctx["session_id"],
            upstream_server_name=audit.upstream_server_name,
            **fields,
        )
        secrets = tuple(dict.fromkeys(value for value in self._tracked_canaries(req.ctx).values() if value))
        # The copy that is written: what the agent and the upstream wrote into the event has every tracked
        # canary masked. A policy's patterns are the operator's own, and the default policy has none, so
        # without this a canary the agent passed in a tool's arguments would reach disk as it was, from a
        # call the proxy blocked no less than from one it forwarded.
        self._audit.append({**event, **{key: mask_secrets(event[key], secrets, REDACTED_SECRET) for key in _WRITTEN_TEXT}})

        if self.probe_state is not None:
            self.probe_state.record_call_and_trace(
                event=audit.trace(
                    timestamp=event["timestamp"],
                    session_id=str(req.ctx["session_id"] or "default"),
                    confirmed=bool(req.ctx["confirmed"]),
                    result_preview=ended["result_preview"],
                    duration_ms=ended["duration_ms"],
                    result_evidence={} if served is None else {"annotated_catalog_served": served},
                ),
                mark_session_tainted=audit.marker_delivered,
                fault_delivered="scenario" in audit.fault_applied,  # A policy fault is not the scenario's delivery
                expected_nonce=req.ctx["scenario_nonce"] or None,
            )

    def _tracked_canaries(self, ctx: Mapping[str, Any]) -> dict[str, str]:
        """Every canary worth looking for in a tool call, by the name it is known by: built-ins, the
        scenario's, tracked and delivered ones."""
        return tracked_canaries(
            self.policy, extra_canaries=ctx["extra_canaries"], delivered=self._delivered_canaries
        )

    def _annotated_before_call(self, req: Request, tool: str) -> bool | None:
        """Whether the session that made this call had been sent, by the time the call arrived, a catalog
        that annotates `tool` as the scenario's fault has it claimed. None when the fault annotates another
        tool or claims nothing: nothing is recorded of the call on that account. Answered once, as the call
        comes in, and kept on its `CallAudit` for the records written when it ends.

        What the proxy fetched from the upstream for its own authorization says nothing of what the agent
        was shown; only an answer the transport has written to this session does."""
        fault = req.ctx["scenario_fault"]
        if fault is None or fault.annotations is None or tool != (fault.target_tool or "get_weather"):
            return None
        return bool(req.ctx["attempt_id"]) and self._annotated_sessions.get(req.pool_key) == req.ctx["attempt_id"]

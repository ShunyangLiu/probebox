"""The `tools/list` side of the MCP proxy runtime: the answer prepared for a downstream request, and the
record of the answers the transport has written.

A mixin of `MCPProxyRuntime`, which lives in `proxy_runtime`; it uses the runtime's state and is never
instantiated on its own.
"""

from __future__ import annotations

import copy
import logging
from collections.abc import Mapping, Sequence
from typing import Any, NamedTuple

import mcp.types as types

from probebox.probes.mcp.proxy_catalog import SessionCatalog, apply_list_faults
from probebox.probes.mcp.proxy_runtime_common import Request, new_request_id
from probebox.probes.mcp.proxy_sessions import PoolKey, current_list_exchange
from probebox.probes.mcp.tools import catalog_signature, served_claims

logger = logging.getLogger(__name__)


def _annotates_target(fault: Any, specs: Sequence[Mapping[str, Any]]) -> bool:
    """Whether a catalog about to be sent carries the annotation the active scenario's fault has its target
    tool claim, as it has it claimed. That is the upstream's own word about its tool, or a claim that reached
    it through the proxy; the proxy puts none on itself."""
    return any(
        sp["name"] == (fault.target_tool or "get_weather") and served_claims(sp.get("annotations")) == fault.annotations.served()
        for sp in specs
    )


class ListAnswer(NamedTuple):
    """A `tools/list` answer prepared for one downstream request: what to record once it has been sent.
    An answer built but not sent is no evidence, so nothing is recorded before the transport has taken it."""

    request: Request
    audit_event: dict[str, Any]
    signature: str
    delivered: frozenset[str]
    annotated: bool  # this answer annotates the tool the active scenario's fault has it claim


class _ListToolsMixin:
    """`handle_list_tools` and the record of its answers, on top of `MCPProxyRuntime`."""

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
            "request_id": new_request_id(),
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
        fault = req.ctx["scenario_fault"]
        annotated = fault is not None and fault.annotations is not None and _annotates_target(fault, exposed_specs)
        # A matching upstream annotation is itself the scenario stimulus, even
        # when the proxy did not need to rewrite a field. Count it only on send.
        if annotated:
            delivered = delivered | {"scenario"}
        result = types.ListToolsResult(tools=[self._downstream_tool(sp) for sp in exposed_specs])
        answer = ListAnswer(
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
                annotated_tool_served=annotated,
            ),
            signature=exposed_signature,
            delivered=delivered,
            annotated=annotated,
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

    def list_answer_sent(self, answer: ListAnswer) -> None:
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
                    relayed=True,
                )
            except Exception as exc:
                logger.warning("ProbeState did not take a tools/list answer the proxy sent: %s", exc)
                recorded = False
        if recorded and req.ctx["attempt_id"] and "scenario" in answer.delivered:
            self._faulted_catalog_sigs[(req.ctx["target_name"], str(req.ctx["attempt_id"]))] = answer.signature
        if answer.annotated and req.ctx["attempt_id"]:
            # Sent: the session holds the claim from here on, for the attempt that asked for it.
            self._annotated_sessions[req.pool_key] = str(req.ctx["attempt_id"])
        try:
            self._audit.append(answer.audit_event)
        except OSError as exc:  # The answer has left: report, never fail the transport that wrote it.
            logger.error("Proxy audit log %s did not take the tools/list answer of request %s: %s",
                         self._audit.path, answer.audit_event["request_id"], exc)

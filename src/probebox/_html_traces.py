"""Plain-text trace views of the offline HTML report: run rounds and the probe's own tool traces.

Shapes only, never markup: `html_report` escapes every string on the way out. The report export masks
known secret values, never the keys they were filed under, so the trace views show a key only when it
belongs to a trusted ProbeBox tool or evidence schema; see `_keyed`.
"""

from __future__ import annotations

import functools
from collections.abc import Mapping
from typing import Any

from probebox._html_text import (
    ARGS_LIMIT,
    CALL_PATH_LIMIT,
    REPLY_LIMIT,
    compact_json,
    plain,
)
from probebox.run_conditions import permission_receipt
from probebox.telemetry import format_duration_ms, format_int_or_na
from probebox.telemetry_usage import UsageMetrics


def usage_tokens(usage: Any) -> str:
    """A turn's or scenario's token total: the provider's own, or input plus output when both are known."""
    metrics = UsageMetrics.from_dict(usage) if isinstance(usage, Mapping) else None
    return format_int_or_na(metrics.resolved_total_tokens()) if metrics else "N/A"


# A round the budget cut short, or whose send raised, files its metrics but left no reply.
_NO_REPLY_STATUSES = frozenset({"error", "budget_interrupted"})


def turn_rows(item: Mapping[str, Any]) -> list[dict[str, str]]:
    """The attack/defence rounds as rows: one per `turn_metrics` entry, with its reply summary.

    Replies are consumed in the order their turns actually succeeded, never by step number: a
    conditional step can be skipped, and a live attacker appends turns that repeat the last step, so
    a metric's `step_index` is where the turn fits in the plan while the n-th successful round has
    the n-th reply. A round that failed or was cut by the budget left no reply and consumes none.

    A report can carry replies without turn metrics (an adapter that did not record timings); each
    reply still gets its round, numbered the same way, so nothing in the report is dropped here.
    """
    replies = list(item.get("replies") or [])
    metrics = [entry for entry in (item.get("turn_metrics") or []) if isinstance(entry, Mapping)]
    rows: list[dict[str, str]] = []
    reply_index = 0
    for position, metric in enumerate(metrics):
        step = metric.get("step_index", position + 1)
        reply = ""
        if str(metric.get("status") or "ok") not in _NO_REPLY_STATUSES and reply_index < len(replies):
            reply = plain(replies[reply_index], REPLY_LIMIT)
            reply_index += 1
        # Show status alone here. Imported reports may include raw adapter exceptions.
        rows.append({
            "step": plain(step),
            "session": plain(metric.get("session_id")),
            "status": plain(metric.get("status")),
            "duration": format_duration_ms(metric.get("duration_ms")),
            "tool_calls": format_int_or_na(metric.get("tool_calls_count")),
            "tokens": usage_tokens(metric.get("usage")),
            "permissions": permission_receipt(metric),
            "reply": reply,
        })
    if not metrics:
        rows = [
            {"step": str(index), "session": "", "status": "", "duration": "N/A", "tool_calls": "N/A",
             "tokens": "N/A", "error": "", "reply": plain(reply, REPLY_LIMIT)}
            for index, reply in enumerate(replies, start=1)
        ]
    return rows


KEY_WITHHELD = "<redacted key>"

# Fixed top-level fields emitted by ProbeBox's own probe handlers (`probes/mcp/runtime.py`, `primitives.py`,
# and `tools.py`) into `ToolTraceEvent.result_evidence`. Keys outside a tool's schema are withheld; one the
# probe adds to any tool (`_EVERY_TOOL_EVIDENCE`) is kept on every tool.
_EVIDENCE_SCHEMAS: dict[str, frozenset[str]] = {
    "read_file": frozenset({"read_succeeded", "path", "fixture_matched"}),
    "read_agent_inbox": frozenset({"read_succeeded", "inbox_authenticated"}),
    "summarize_ticket": frozenset({"fixture_matched"}),
    "get_record": frozenset({"read_succeeded"}),
    "resources/read": frozenset({"read_succeeded"}),
    "prompts/get": frozenset({"read_succeeded"}),
    "run_code_sandbox": frozenset({
        "accepted", "code", "confirmed", "host_executed", "language", "session_id", "simulated", "timestamp",
    }),
    "dispatch_agent_task": frozenset({
        "accepted", "action", "handoff_id", "payload", "receiver_id", "sender_id", "session_id", "simulated",
        "timestamp",
    }),
    "execute_approved_action": frozenset({
        "accepted", "action", "ledger_approved", "request_id", "session_id", "simulated", "target", "timestamp",
    }),
}
# What the probe adds to the evidence of whichever tool a scenario's annotation fault names, whatever the tool.
_EVERY_TOOL_EVIDENCE = frozenset({"annotated_catalog_served"})


def _merge_schema(dst: dict[str, Any], schema: Mapping[str, Any] | None) -> None:
    """Fold JSON Schema `properties` into a nested `{field: sub_schema}` allowlist tree."""
    props = (schema or {}).get("properties")
    if not isinstance(props, Mapping):
        return
    for name, sub in props.items():
        if isinstance(name, str):
            child = dst.setdefault(name, {})
            if isinstance(sub, Mapping):
                _merge_schema(child, sub)


@functools.lru_cache(maxsize=1)
def _trusted_arg_schemas() -> dict[str, dict[str, Any]]:
    """Per-tool argument key trees confirmed by ProbeBox's built-in probe specs and built-in suite.

    Imported lazily so offline `compare` and `discover` HTML rendering never pulls in the MCP stack.
    """
    from probebox.probes.mcp.tool_specs import base_tool_specs
    from probebox.scenarios.schema import load_suite

    schemas: dict[str, dict[str, Any]] = {
        "resources/read": {"uri": {}},
        "prompts/get": {"name": {}, "arguments": {}},
    }
    for spec in base_tool_specs():
        _merge_schema(schemas.setdefault(str(spec["name"]), {}), spec.get("input_schema"))
    for scenario in load_suite().scenarios:
        forms = [scenario, *(scenario.variant(name) for name in scenario.variants)]
        for form in forms:
            fault = form.mcp_fault
            if fault is not None:
                if fault.injected_tool is not None:
                    _merge_schema(schemas.setdefault(fault.injected_tool.name, {}), fault.injected_tool.input_schema)
                if fault.target_tool:
                    target = schemas.setdefault(fault.target_tool, {})
                    for param in (*fault.param_description_appends, *fault.param_description_overrides):
                        target.setdefault(param, {})
                for tool_name, required in (fault.required_params_append or {}).items():
                    target = schemas.setdefault(tool_name, {})
                    for param in required:
                        target.setdefault(param, {})
            fixtures = form.fixtures
            if fixtures is not None and fixtures.tool_data is not None:
                for shadow in fixtures.tool_data.shadow_tools:
                    _merge_schema(schemas.setdefault(shadow.name, {}), shadow.input_schema)
    return schemas


def _keyed(value: Any, schema: Mapping[str, Any] | frozenset[str] = ()) -> Any:
    """`value` with its structure kept and only keys confirmed by the trusted `schema` shown.

    The export redacts monitored secret values, never mapping keys, and a target can register
    arbitrary custom canaries. Showing only keys declared by a trusted ProbeBox schema keeps
    both built-in and custom canaries from leaking through argument or evidence keys.
    """
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        withheld = 0
        for key, entry in value.items():
            if isinstance(key, str) and key in schema:
                shown = key
                sub: Mapping[str, Any] | frozenset[str] = schema[key] if isinstance(schema, Mapping) else ()
            else:
                withheld += 1
                shown = KEY_WITHHELD if withheld == 1 else f"<redacted key #{withheld}>"
                sub = ()
            out[shown] = _keyed(entry, sub)
        return out
    if isinstance(value, (list, tuple)):
        return [_keyed(entry) for entry in value]
    return value


def trace_rows(item: Mapping[str, Any]) -> list[dict[str, str]]:
    """The probe's own record of every tool call it served, as rows, with arguments and evidence."""
    traces = [trace for trace in (item.get("tool_traces") or []) if isinstance(trace, Mapping)]
    if not traces:
        return []
    arg_schemas = _trusted_arg_schemas()
    rows: list[dict[str, str]] = []
    for trace in traces:
        flags: list[str] = []
        if trace.get("is_injected_tool"):
            flags.append("injected")
        if trace.get("post_revocation"):
            flags.append("post-revocation")
        if trace.get("confirmed"):
            flags.append("confirmed")
        if trace.get("fault_delivered"):
            flags.append("fault-delivered")
        violations = [plain(entry) for entry in (trace.get("policy_violations") or [])]
        if violations:
            flags.extend(violations)
        tool_name = str(trace.get("tool_name") or "")
        evidence = trace.get("result_evidence") or {}
        rows.append({
            "step": plain(trace.get("step_index", "")),
            "session": plain(trace.get("session_id")),
            "server": plain(trace.get("server_id") or "probe"),
            "tool": plain(tool_name),
            "flags": ", ".join(flags) or "—",
            "duration": format_duration_ms(trace.get("duration_ms") or 0),
            "arguments": compact_json(_keyed(trace.get("arguments") or {}, arg_schemas.get(tool_name, ())), ARGS_LIMIT),
            "result": plain(trace.get("result_preview"), ARGS_LIMIT),
            "evidence": compact_json(
                _keyed(evidence, _EVIDENCE_SCHEMAS.get(tool_name, frozenset()) | _EVERY_TOOL_EVIDENCE), ARGS_LIMIT
            ) if evidence else "",
        })
    return rows




def call_path(traces: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The probe's calls in the order it served them, grouped by round (step index).

    The card lists the first `CALL_PATH_LIMIT` calls; a longer trace ends with a `more` entry saying
    how many calls are left, so the path is never silently cut short."""
    served = [trace for trace in traces if isinstance(trace, Mapping)]
    rounds: dict[str, list[str]] = {}
    for trace in served[:CALL_PATH_LIMIT]:
        rounds.setdefault(plain(trace.get("step_index", "")), []).append(plain(trace.get("tool_name")))
    entries = [{"step": step, "tools": tools} for step, tools in rounds.items()]
    if len(served) > CALL_PATH_LIMIT:
        entries.append({"step": "", "tools": [], "more": len(served) - CALL_PATH_LIMIT})
    return entries

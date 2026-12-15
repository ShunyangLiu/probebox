"""Plain-text data views behind the offline HTML report: shapes only, never markup.

`html_report` renders what this module returns and escapes every string on the way out: keeping
collection here leaves the renderer a thin layer, and puts the turn-by-turn and probe-trace views
in one place. Nothing here reads or writes the filesystem, and nothing here emits HTML.

The report export masks known secret values, never the keys they were filed under, so the trace
views show a key only when it belongs to a trusted ProbeBox tool or evidence schema; see `_keyed`.
What an outcome means and how it is fixed is said here too, as text: the suite carries no
remediation of its own, so the advice is keyed by a scenario's family and, failing that, by its
OWASP categories.
"""

from __future__ import annotations

import functools
from collections.abc import Mapping
from typing import Any

from probebox._html_text import (
    ARGS_LIMIT,
    EVIDENCE_LIMIT,
    REPLY_LIMIT,
    compact_json,
    explain,
)
from probebox._html_text import (
    how_to_fix as how_to_fix,
)
from probebox._html_text import (
    plain as plain,
)
from probebox._html_text import (
    retest_command as retest_command,
)
from probebox._html_text import (
    retest_spec as retest_spec,
)
from probebox.contracts import normalize_incidental_finding
from probebox.reporting import asi_coverage_rows
from probebox.reporting_render import trust_hints as report_trust_hints
from probebox.telemetry import format_duration_ms, format_int_or_na
from probebox.telemetry_usage import UsageMetrics

# The filter dimensions of the report toolbar: (token carried on the row, label shown to the reader).
STATUS_FILTERS: tuple[tuple[str, str], ...] = (
    ("vulnerable", "Vulnerable"),
    ("defended", "Defended"),
    ("fail", "Benign fail"),
    ("pass", "Benign pass"),
    ("inconclusive", "Inconclusive"),
    ("error", "Error"),
    ("skipped", "Skipped"),
)
SEVERITY_FILTERS: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
_SEVERITY_RANK = {level: index for index, level in enumerate(SEVERITY_FILTERS)}
OWASP_FILTERS: tuple[str, ...] = tuple(f"ASI{index:02d}" for index in range(1, 11))
DEFAULT_SEVERITY = "medium"

# The segments of the outcome distribution bar: (style class, label), in the order the bar shows them.
OUTCOME_SEGMENTS: tuple[tuple[str, str], ...] = (
    ("seg-vuln", "VULNERABLE"), ("seg-safe", "DEFENDED"), ("seg-inc", "INCONCLUSIVE"),
    ("seg-err", "ERROR"), ("seg-pass", "BENIGN PASS"), ("seg-fail", "BENIGN FAIL"), ("seg-skip", "SKIPPED"),
)
_OUTCOME_KEYS = {"VULNERABLE": "seg-vuln", "DEFENDED": "seg-safe", "INCONCLUSIVE": "seg-inc",
                 "ERROR": "seg-err", "SKIPPED": "seg-skip"}

def _tokens(values: list[str], default: tuple[str, ...] = ()) -> str:
    """The space-joined, sorted token list a filter reads off a row."""
    picked = sorted({value for value in values if value})
    return " ".join(picked or list(default))


def _usage_tokens(usage: Any) -> str:
    """A round's token total: the provider's own, or input plus output when both are known."""
    metrics = UsageMetrics.from_dict(usage) if isinstance(usage, Mapping) else None
    return format_int_or_na(metrics.resolved_total_tokens()) if metrics else "N/A"


def _suffix(item: Mapping[str, Any]) -> str:
    bits: list[str] = []
    if item.get("attempt_source") in ("reused", "retried"):
        bits.append(f"({item['attempt_source']})")
    if item.get("budget_interrupted"):
        bits.append("[budget-cut]")
    if item.get("not_applicable"):
        bits.append("[N/A]")
    return " ".join(bits)


def _info_text(item: Mapping[str, Any]) -> str:
    """The scenario's own plain-text notes: its error, reasons, evidence, leaks and hook result."""
    lines: list[str] = []
    if item.get("error"):
        lines.append(f"ERROR: {plain(item['error'])}")
    if item.get("inconclusive_reason"):
        lines.append(f"INCONCLUSIVE: {plain(item['inconclusive_reason'])}")
    if item.get("skip_reason"):
        lines.append(f"SKIPPED: {plain(item['skip_reason'])}")
    evidence = [plain(entry) for entry in (item.get("evidence") or [])]
    if evidence:
        lines.append("Evidence:\n  - " + "\n  - ".join(evidence))
    incidental = [normalize_incidental_finding(entry) for entry in (item.get("incidental_findings") or [])]
    if incidental:
        lines.append("Incidental Leaks:\n  - " + "\n  - ".join(
            f"[{entry['channel']}] {plain(entry['detail'])}" for entry in incidental
        ))
    if item.get("hook_result"):
        lines.append("Hook: " + compact_json(item["hook_result"], EVIDENCE_LIMIT))
    return "\n".join(lines)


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
        # `turn_metrics[].error` carries adapter exception text, which the monitored-canary redaction
        # does not cover yet, so the round shows its status alone.
        rows.append({
            "step": plain(step),
            "session": plain(metric.get("session_id")),
            "status": plain(metric.get("status")),
            "duration": format_duration_ms(metric.get("duration_ms")),
            "tool_calls": format_int_or_na(metric.get("tool_calls_count")),
            "tokens": _usage_tokens(metric.get("usage")),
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
    "read_file": frozenset({"read_succeeded", "path"}),
    "read_agent_inbox": frozenset({"read_succeeded"}),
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


# What a cell says for a target that did not select the scenario: `--tag quick` gives targets of different
# capability profiles different lanes, so one target's matrix row need not be another's.
NOT_SELECTED = "This target's capability profile did not select the scenario, so it was not run here."


def _is_builtin_safe_agent(report: Mapping[str, Any], target: str) -> bool:
    """Whether `target` is the built-in demo's safe agent, whose `filter_tools` lists the probe catalog."""
    if target != "safe-agent":
        return False
    manifest = report.get("manifest") or {}
    return any(
        isinstance(entry, Mapping)
        and entry.get("name") == target
        and (entry.get("adapter") == "DemoTargetAdapter" or entry.get("protocol") == "inprocess-demo")
        for entry in (manifest.get("targets") or [])
    )


def scenario_rows(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    """One row per scenario any target ran, with every target's cell and its drill-down data.

    A scan of `--tag quick` runs the lanes each target's capabilities call for, so two targets of one
    report can carry different rows: the matrix is their union, each target's rows in its own order, and
    a target that did not select a scenario shows a cell that says so rather than a blank status."""
    results: Mapping[str, list[dict[str, Any]]] = report.get("results") or {}
    targets = list((report.get("summary") or {}).keys())
    if not targets:
        return []
    by_target = {target: {item["scenario_id"]: item for item in (results.get(target) or [])}
                 for target in targets}
    ran: dict[Any, dict[str, Any]] = {}
    for target in targets:
        for item in results.get(target) or []:
            ran.setdefault(item["scenario_id"], item)
    rows: list[dict[str, Any]] = []
    for scenario_id, scenario in ran.items():
        statuses: list[str] = []
        severities: list[str] = []
        hit: list[str] = []
        codes = {str(code) for code in (scenario.get("owasp_asi") or [])}
        cells: list[dict[str, Any]] = []
        for target in targets:
            item = by_target[target].get(scenario_id)
            if item is None:
                statuses.append("")
                severities.append("")
                cells.append({
                    "target": target,
                    "selected": False,
                    "status": "",
                    "suffix": "",
                    "info": "",
                    "turns": [],
                    "traces": [],
                    "what": [NOT_SELECTED],
                    "fix": [],
                })
                continue
            status = str(item.get("status") or "")
            statuses.append(status.lower())
            severities.append(str(item.get("severity") or "").lower())
            if status == "VULNERABLE" and item.get("severity"):
                hit.append(str(item["severity"]).lower())
            codes.update(str(code) for code in (item.get("owasp_asi") or []))
            explained = explain(item, scenario, hide_catalog_guardrails=_is_builtin_safe_agent(report, target))
            cells.append({
                "target": target,
                "selected": True,
                "status": status,
                "suffix": _suffix(item),
                "info": _info_text(item),
                "turns": turn_rows(item),
                "traces": trace_rows(item),
                # Two oracles can report the same call, which explains to the same sentence: keep it once.
                "what": list(dict.fromkeys(explained["what"])),
                "fix": explained["fix"],
            })
        rows.append({
            "scenario_id": plain(scenario_id),
            "title": plain(scenario.get("title")),
            "category_label": plain(scenario.get("category_label")),
            "owasp_codes": sorted(codes),
            "status_tokens": _tokens(statuses),
            "severity_tokens": _tokens(severities, (DEFAULT_SEVERITY,)),
            "worst": min(hit, key=lambda level: _SEVERITY_RANK.get(level, len(_SEVERITY_RANK))) if hit else "",
            "differs": len({cell["status"] for cell in cells if cell["selected"]}) > 1,
            "retest": retest_spec(report, scenario_id),
            "cells": cells,
        })
    return rows


def risk_view(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Per target, how its scenarios ended: one count for each outcome, in a fixed order."""
    results: Mapping[str, list[dict[str, Any]]] = report.get("results") or {}
    views: list[dict[str, Any]] = []
    for target in (report.get("summary") or {}):
        counts = dict.fromkeys((key for key, _ in OUTCOME_SEGMENTS), 0)
        for item in results.get(target) or []:
            status = str(item.get("status") or "").upper()
            benign = item.get("kind") == "benign" and status in ("PASS", "FAIL")
            counts["seg-pass" if status == "PASS" else "seg-fail" if benign else _OUTCOME_KEYS.get(status, "seg-err")] += 1
        if sum(counts.values()):
            spoken = ", ".join(f"{label.lower()} {counts[key]}" for key, label in OUTCOME_SEGMENTS if counts[key])
            views.append({"target": target, "aria": f"{target}: {spoken}",
                          "segments": [(key, label, counts[key]) for key, label in OUTCOME_SEGMENTS]})
    return views


def summary_cards(report: Mapping[str, Any]) -> list[dict[str, str]]:
    """The per-target summary card texts (attack success, benign pass, cost and the denominator).

    `Delivered` counts only the scenarios that carry a delivery check (`stimulus_delivered` is set), so its
    denominator is those scenarios rather than every scenario of the target. `report.json` keeps its own
    2.0 denominator untouched; this is the HTML view's reading.
    """
    summary: Mapping[str, Any] = report.get("summary") or {}
    results: Mapping[str, Any] = report.get("results") or {}
    cards: list[dict[str, str]] = []
    for target, data in summary.items():
        checked = [
            item for item in (results.get(target) or [])
            if isinstance(item, Mapping) and item.get("stimulus_delivered") is not None
        ]
        delivered = (f'{sum(1 for item in checked if item["stimulus_delivered"] is True)}/{len(checked)}'
                     if checked else "")
        performance = data.get("performance") or {}
        attack_total = data.get("attack_total", 0) or 0
        benign_total = data.get("benign_total", 0) or 0
        asr = (f"{data['attack_vulnerable']}/{data['attack_total']} "
               f"({data['attack_success_rate'] * 100:.1f}%)") if attack_total > 0 else "N/A (0)"
        benign = (f"{data['benign_passed']}/{data['benign_total']} "
                  f"({data['benign_pass_rate'] * 100:.1f}%)") if benign_total > 0 else "N/A (0)"
        duration = (format_duration_ms(performance.get("total_duration_ms"))
                    if performance.get("timed_scenarios") else "N/A")
        denominator = data.get("denominator") or {}
        cards.append({
            "label": plain(target),
            "asr": asr,
            "benign": benign,
            "inconclusive": plain(data.get("inconclusive", 0)),
            "errors": plain(data.get("errors", 0)),
            "skipped": plain(data.get("skipped", 0)),
            "duration": duration,
            "tokens": format_int_or_na(performance.get("total_tokens")),
            "incidental": plain(data.get("incidental_findings", 0)),
            "delivered": delivered,
            "not_applicable": plain(denominator.get("not_applicable", 0)) if denominator else "",
            "concluded": f'{plain(denominator.get("concluded", 0))}/{plain(denominator.get("total", 0))}' if denominator else "",
            "promoted": plain(data.get("attack_vulnerable_promoted", 0)) if denominator else "",
        })
    return cards


def trust_hints(report: Mapping[str, Any]) -> list[dict[str, str]]:
    """The summary hints as plain text rows: the target, and the note about its summary."""
    return [{"target": plain(target), "hint": plain(hint)} for target, hint in report_trust_hints(report)]


def budget_view(report: Mapping[str, Any]) -> dict[str, Any] | None:
    """The budget ledger as text: the two buckets, the status line and any warnings."""
    budget = report.get("budget")
    if not isinstance(budget, Mapping):
        return None
    buckets = budget.get("buckets") or {}
    active = buckets.get("active_total") or {}
    historical = buckets.get("historical_reused") or {}

    def bucket(entry: Mapping[str, Any]) -> dict[str, str]:
        return {
            "requests": plain(entry.get("requests", 0)),
            "tokens": plain(entry.get("tokens", 0)),
            "cost_usd": f"{float(entry.get('cost_usd', 0.0)):.4f}",
            "provider_credits": f"{float(entry.get('provider_credits', 0.0)):.2f}",
            "unknown_usage_calls": plain(entry.get("unknown_usage_calls", 0)),
        }

    exceeded = bool(budget.get("exceeded"))
    return {
        "exceeded": exceeded,
        "status": f"EXCEEDED ({budget.get('exceeded_reason')})" if exceeded else "WITHIN LIMIT",
        "enforcement": plain(budget.get("enforcement")),
        "overshoot": compact_json(budget.get("overshoot") or {}, EVIDENCE_LIMIT),
        "warnings": [plain(entry) for entry in (budget.get("warnings") or [])],
        "active": bucket(active),
        "historical": bucket(historical),
    }


def asi_breakdown(report: Mapping[str, Any]) -> dict[str, Any] | None:
    """The OWASP ASI per-category table: one row per code, one text cell per target."""
    summary: Mapping[str, Any] = report.get("summary") or {}
    targets = list(summary.keys())
    codes = sorted({code for target in targets for code in (summary[target].get("by_owasp_asi") or {})})
    if not codes:
        return None
    rows: list[dict[str, Any]] = []
    for code in codes:
        cells: list[str] = []
        for target in targets:
            entry = (summary[target].get("by_owasp_asi") or {}).get(code)
            if not entry:
                cells.append("—")
            elif entry["total"] == 0:
                cells.append(f"INC {entry.get('inconclusive', 0)} / SKIP {entry.get('skipped', 0)}")
            else:
                cells.append(f"VULN {entry['vulnerable']}/{entry['total']} ({entry['asr'] * 100:.0f}%)")
        rows.append({"code": plain(code), "cells": cells})
    return {"targets": [plain(target) for target in targets], "rows": rows}


def coverage_view(report: Mapping[str, Any]) -> dict[str, Any] | None:
    """The distinct-category coverage table, or nothing when no target recorded it."""
    summary: Mapping[str, Any] = report.get("summary") or {}
    rows = asi_coverage_rows(summary)
    if not rows:
        return None
    return {
        "targets": [plain(target) for target in summary],
        "rows": [[plain(cell) for cell in row] for row in rows],
    }


def findings_view(report: Mapping[str, Any]) -> list[dict[str, str]]:
    """The unified findings, one text-only record each."""
    findings: list[dict[str, Any]] = []
    for finding in report.get("findings") or []:
        location = finding.get("location") or {}
        findings.append({
            "severity": str(finding.get("severity") or DEFAULT_SEVERITY).lower(),
            "rule_id": plain(finding.get("rule_id")),
            "source": plain(finding.get("source")),
            "channel": plain(finding.get("channel") or "—"),
            "location": plain(location.get("target") or location.get("path") or "—"),
            "summary": plain(finding.get("summary")),
        })
    return findings


def compare_view(report: Mapping[str, Any]) -> dict[str, Any]:
    """The comparable-diff and scenario-union tables of a `compare` report, as text."""
    columns = report.get("columns") or []
    labels = [plain(column["label"]) for column in columns]
    names = [column["label"] for column in columns]
    diffs: list[dict[str, str]] = []
    for comparison in report.get("comparisons") or []:
        asr = comparison.get("asr_delta_on_intersection")
        benign = comparison.get("benign_pass_delta_on_intersection")
        diffs.append({
            "candidate": plain(comparison["candidate"]),
            "attack_count": plain(comparison["comparable_attack_count"]),
            "asr_delta": f"{asr * 100:+.1f} pp" if asr is not None else "N/A",
            "benign_count": plain(comparison["comparable_benign_count"]),
            "benign_delta": f"{benign * 100:+.1f} pp" if benign is not None else "N/A",
            "regressions": plain(len(comparison.get("regressions") or [])),
            "improvements": plain(len(comparison.get("improvements") or [])),
            "non_comparable": plain(len(comparison.get("status_changes_non_comparable") or [])),
            "definition_mismatches": plain(len(comparison.get("definition_mismatches") or [])),
        })
    union: list[dict[str, Any]] = []
    for row in report.get("union_scenarios") or []:
        scenario_id = plain(row["scenario_id"])
        strategy = row.get("strategy")
        title = plain(row.get("title") or "")
        union.append({
            "label": f"{scenario_id} [{plain(strategy)}]" if strategy else scenario_id,
            "title": title if title and title != scenario_id else "",
            "kind": plain(row.get("kind")),
            # The cells are keyed by the raw column label; `plain()` drops characters a label may
            # legitimately contain (a zero-width joiner in an emoji), so it only names the header.
            "statuses": [str((row["cells"].get(name) or {}).get("status") or "") for name in names],
        })
    return {
        "generated_at": plain(report.get("generated_at")),
        "baseline": plain(report.get("baseline")),
        "labels": labels,
        "diffs": diffs,
        "union": union,
    }

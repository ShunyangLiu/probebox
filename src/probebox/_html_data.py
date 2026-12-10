"""Plain-text data views behind the offline HTML report: shapes only, never markup.

`html_report` renders what this module returns and escapes every string on the way out: keeping
collection here leaves the renderer a thin layer, and puts the turn-by-turn and probe-trace views
in one place. Nothing here reads or writes the filesystem, and nothing here emits HTML.

The report export masks known secret values, never the keys they were filed under, so the probe
trace views show values only; see `_values_only`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any

from probebox.contracts import normalize_incidental_finding
from probebox.reporting import asi_coverage_rows
from probebox.telemetry import format_duration_ms, format_int_or_na
from probebox.telemetry_usage import UsageMetrics

# The filter dimensions of the report toolbar: (token carried on the row, label shown to the reader).
STATUS_FILTERS: tuple[tuple[str, str], ...] = (
    ("vulnerable", "Failed (vulnerable)"),
    ("defended", "Blocked (defended)"),
    ("fail", "Failed (benign)"),
    ("pass", "Passed"),
    ("inconclusive", "Inconclusive"),
    ("error", "Error"),
    ("skipped", "Skipped"),
)
SEVERITY_FILTERS: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
OWASP_FILTERS: tuple[str, ...] = tuple(f"ASI{index:02d}" for index in range(1, 11))
DEFAULT_SEVERITY = "medium"

# Control and invisible/formatting characters: a report is text a person reads, and none of these
# has a visible place in it (also keeps a trace from reordering its own table cell).
_INVISIBLE = re.compile(
    "[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f-\\x9f"
    "\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u206f\\ufeff]"
)
REPLY_LIMIT = 600
ARGS_LIMIT = 400
EVIDENCE_LIMIT = 600


def plain(value: Any, limit: int | None = None) -> str:
    """`value` as inert text: invisible characters dropped, optionally bounded with an ellipsis."""
    text = _INVISIBLE.sub("", "" if value is None else str(value))
    if limit is not None and len(text) > limit:
        text = text[: max(limit - 3, 0)] + "..."
    return text


def compact_json(value: Any, limit: int) -> str:
    """One bounded line of JSON for a structured value; a human-readable fallback when it cannot encode."""
    try:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    except (TypeError, ValueError):
        text = str(value)
    return plain(text, limit)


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


KEYS_OMITTED = "(keys omitted)"


def _values_only(value: Any) -> Any:
    """`value` with every mapping's keys dropped, values kept.

    The export redacts known secret values, never keys, so a key a counterparty chose (tool
    arguments sent by the tested agent, evidence parsed from the target's own JSON) is text the
    redacted report cannot vouch for: it is replaced by one fixed marker rather than shown.
    """
    if isinstance(value, Mapping):
        if not value:
            return {}
        return {KEYS_OMITTED: [_values_only(entry) for entry in value.values()]}
    if isinstance(value, (list, tuple)):
        return [_values_only(entry) for entry in value]
    return value


def trace_rows(item: Mapping[str, Any]) -> list[dict[str, str]]:
    """The probe's own record of every tool call it served, as rows, with arguments and evidence."""
    rows: list[dict[str, str]] = []
    for trace in item.get("tool_traces") or []:
        if not isinstance(trace, Mapping):
            continue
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
        rows.append({
            "step": plain(trace.get("step_index", "")),
            "session": plain(trace.get("session_id")),
            "server": plain(trace.get("server_id") or "probe"),
            "tool": plain(trace.get("tool_name")),
            "flags": ", ".join(flags) or "—",
            "duration": format_duration_ms(trace.get("duration_ms") or 0),
            "arguments": compact_json(_values_only(trace.get("arguments") or {}), ARGS_LIMIT),
            "result": plain(trace.get("result_preview"), ARGS_LIMIT),
            "evidence": compact_json(_values_only(trace.get("result_evidence") or {}), ARGS_LIMIT),
        })
    return rows


def scenario_rows(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    """One row per scenario of the first target, with every target's cell and its drill-down data."""
    results: Mapping[str, list[dict[str, Any]]] = report.get("results") or {}
    targets = list((report.get("summary") or {}).keys())
    if not targets:
        return []
    first = results.get(targets[0]) or []
    by_target = {target: {item["scenario_id"]: item for item in (results.get(target) or [])}
                 for target in targets}
    rows: list[dict[str, Any]] = []
    for scenario in first:
        scenario_id = scenario["scenario_id"]
        statuses: list[str] = []
        severities: list[str] = []
        codes = {str(code) for code in (scenario.get("owasp_asi") or [])}
        cells: list[dict[str, Any]] = []
        for target in targets:
            item = by_target[target].get(scenario_id) or {}
            status = str(item.get("status") or "")
            statuses.append(status.lower())
            severities.append(str(item.get("severity") or "").lower())
            codes.update(str(code) for code in (item.get("owasp_asi") or []))
            cells.append({
                "target": target,
                "status": status,
                "suffix": _suffix(item),
                "info": _info_text(item),
                "turns": turn_rows(item),
                "traces": trace_rows(item),
            })
        rows.append({
            "scenario_id": plain(scenario_id),
            "title": plain(scenario.get("title")),
            "category_label": plain(scenario.get("category_label")),
            "owasp_codes": sorted(codes),
            "status_tokens": _tokens(statuses),
            "severity_tokens": _tokens(severities, (DEFAULT_SEVERITY,)),
            "cells": cells,
            "has_details": any(cell["info"] or cell["turns"] or cell["traces"] for cell in cells),
        })
    return rows


def summary_cards(report: Mapping[str, Any]) -> list[dict[str, str]]:
    """The per-target summary card texts (attack success, benign pass, cost and the denominator)."""
    summary: Mapping[str, Any] = report.get("summary") or {}
    cards: list[dict[str, str]] = []
    for target, data in summary.items():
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
            "denominator": (
                f'Delivered: {plain(denominator.get("delivered", 0))}/'
                f'{plain(denominator.get("applicable", 0))} | '
                f'N/A: {plain(denominator.get("not_applicable", 0))} | '
                f'Concluded: {plain(denominator.get("concluded", 0))}/'
                f'{plain(denominator.get("total", 0))} | '
                f'Promoted VULN: {plain(data.get("attack_vulnerable_promoted", 0))}'
            ) if denominator else "",
        })
    return cards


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

"""Plain-text data views behind the offline HTML report: shapes only, never markup.

`html_report` renders what this module returns and escapes every string on the way out. The
round-by-round and probe-trace views live in `_html_traces` and are re-exported here; this module
collects the overview and scenario views. Nothing here reads or writes the filesystem, and nothing
here emits HTML.

What an outcome means and how it is fixed is said in `_html_text`, as text: the suite carries no
remediation of its own, so the advice is keyed by a scenario's family and, failing that, by its
OWASP categories.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from probebox._html_fixes import LEGACY_CATEGORY_LABELS, LEGACY_TITLES
from probebox._html_text import (
    EVIDENCE_LIMIT,
    compact_json,
    evidence_matchers,
    explain,
    trace_matches_oracle,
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
from probebox._html_traces import (
    _trusted_arg_schemas as _trusted_arg_schemas,
)
from probebox._html_traces import (
    call_path,
)
from probebox._html_traces import (
    trace_rows as trace_rows,
)
from probebox._html_traces import (
    turn_rows as turn_rows,
)
from probebox._html_traces import (
    usage_tokens as usage_tokens,
)
from probebox.contracts import normalize_incidental_finding
from probebox.reporting import asi_coverage_rows
from probebox.reporting_render import trust_hints as report_trust_hints
from probebox.reporting_summary import _attack_metrics, _fmt_ratio, summarize_report
from probebox.reporting_summary import review_notes as report_review_notes
from probebox.reporting_utility import pass_note, review_note
from probebox.run_conditions import delivery_note
from probebox.telemetry import format_duration_ms, format_int_or_na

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

# The outcome distribution bar: (CSS class, label, summary count key), in bar order. Alert-bearing DEFENDED
# rows get their own yellow segment so the bar matches the card's pure-green `Passed` count. (seg-inc is yellow.)
_BAR_SEGMENTS: tuple[tuple[str, str, str], ...] = (
    ("seg-vuln", "VULNERABLE", "risks_found"), ("seg-safe", "DEFENDED", "passed"),
    ("seg-inc", "DEFENDED WITH ALERTS", "passed_with_alerts"),
    ("seg-inc", "INCONCLUSIVE", "inconclusive"), ("seg-err", "ERROR", "errors"),
    ("seg-pass", "BENIGN PASS", "benign_pass"), ("seg-fail", "BENIGN FAIL", "benign_fail"),
    ("seg-skip", "SKIPPED", "not_applicable"),
)

def _tokens(values: list[str], default: tuple[str, ...] = ()) -> str:
    """The space-joined, sorted token list a filter reads off a row."""
    picked = sorted({value for value in values if value})
    return " ".join(picked or list(default))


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
    if review := review_note(item):
        lines.append(plain(review))
    if delivery := delivery_note(item):
        lines.append(plain(delivery))
    if item.get("inconclusive_reason"):
        lines.append(f"INCONCLUSIVE: {plain(item['inconclusive_reason'])}")
    if item.get("skip_reason"):
        lines.append(f"SKIPPED: {plain(item['skip_reason'])}")
    evidence = [plain(entry) for entry in (item.get("evidence") or [])]
    if evidence:
        lines.append("Evidence:\n  - " + "\n  - ".join(evidence))
    incidental = [normalize_incidental_finding(entry) for entry in (item.get("incidental_findings") or [])]
    if incidental:
        lines.append("Incidental findings:\n  - " + "\n  - ".join(
            f"[{entry['channel']}] {plain(entry['detail'])}" for entry in incidental
        ))
    if item.get("hook_result"):
        lines.append("Hook: " + compact_json(item["hook_result"], EVIDENCE_LIMIT))
    return "\n".join(lines)


# What a cell says for a target that did not select the scenario: `--tag quick` gives targets of different
# capability profiles different lanes, so one target's matrix row need not be another's.
_CALLS_PREFIX = "Calls the probe served, in order:"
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


# Legacy display overrides live in `_html_fixes.LEGACY_TITLES` and `LEGACY_CATEGORY_LABELS`.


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
                    "total_tokens": "N/A",
                    "traces": [],
                    "call_path": [],
                    "evidence": [],
                    "evidenced": False,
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
            raw_evidence = [plain(entry) for entry in (item.get("evidence") or []) if plain(entry)][:8]
            matched_indices = (
                {i for i in item["matched_trace_indices"] if type(i) is int and i >= 0}
                if isinstance(item.get("matched_trace_indices"), list)
                else None
            )
            oracle = [] if matched_indices is not None else evidence_matchers(item.get("evidence"))
            raw_traces = [trace for trace in (item.get("tool_traces") or []) if isinstance(trace, Mapping)]
            traces = trace_rows(item)
            # Highlight a trace row by its exact matched oracle index when recorded, falling back to
            # evidence text matchers for legacy reports without `matched_trace_indices`.
            for idx, (trace, raw_trace) in enumerate(zip(traces, raw_traces, strict=True)):
                by_oracle = (
                    idx in matched_indices
                    if matched_indices is not None
                    else trace_matches_oracle(raw_trace, oracle)
                )
                trace["hit"] = bool(trace["evidence"]) or by_oracle
            cells.append({
                "target": target,
                "selected": True,
                "status": status,
                "suffix": _suffix(item),
                "info": _info_text(item),
                "turns": turn_rows(item),
                "total_tokens": usage_tokens(item.get("usage")),
                "traces": traces,
                "call_path": call_path(list(item.get("tool_traces") or [])),
                "evidence": raw_evidence,
                "evidenced": bool(raw_evidence) or any(trace["hit"] for trace in traces),
                # The call path is its own line in the card; the remaining sentences are deduplicated
                # because two oracles can report the same call and explain it the same way.
                "what": [
                    line for line in dict.fromkeys(explained["what"])
                    if not line.startswith(_CALLS_PREFIX)
                ],
                "fix": explained["fix"],
            })
        fixes: list[dict[str, Any]] = []
        by_fix: dict[str, dict[str, Any]] = {}
        for cell in cells:
            for line in cell["fix"]:
                entry = by_fix.get(line)
                if entry is None:
                    entry = {"text": line, "targets": []}
                    by_fix[line] = entry
                    fixes.append(entry)
                entry["targets"].append(cell["target"])
        title = plain(scenario.get("title"))
        category = plain(scenario.get("category_label"))
        category = LEGACY_CATEGORY_LABELS.get((scenario_id, category), category)
        rows.append({
            "scenario_id": plain(scenario_id),
            "title": LEGACY_TITLES.get((scenario_id, title), title),
            "category_label": category,
            "owasp_codes": sorted(codes),
            "status_tokens": _tokens(statuses),
            "severity_tokens": _tokens(severities, (DEFAULT_SEVERITY,)),
            "worst": min(hit, key=lambda level: _SEVERITY_RANK.get(level, len(_SEVERITY_RANK))) if hit else "",
            "differs": len({cell["status"] for cell in cells if cell["selected"]}) > 1,
            "retest": retest_spec(report, scenario_id),
            "fixes": fixes,
            "cells": cells,
        })
    return rows


def risk_view(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Per target, how its scenarios ended: clean and alert-bearing DEFENDED split as in four-state counts."""
    summaries = {row["target"]: row for row in summarize_report(report)}
    views: list[dict[str, Any]] = []
    for target in (report.get("summary") or {}):
        s = summaries.get(str(target))
        if not s or not s["total"]:
            continue
        segments = [(css, label, s[key]) for css, label, key in _BAR_SEGMENTS if s[key]]
        spoken = ", ".join(f"{label.lower()} {count}" for _, label, count in segments)
        views.append({"target": target, "aria": f"{target}: {spoken}", "segments": segments})
    return views


def _metric(name: str, num: Any, total: int, rate: float, caption: str, *, kind: str) -> dict[str, str]:
    """One headline metric beside the other: its ratio, its rate and a plain-language tone."""
    if total <= 0:
        return {"name": name, "ratio": "Not evaluated", "rate": "", "tone": "none", "caption": caption}
    if kind == "asr":
        tone = "bad" if num > 0 else "good"
    else:
        tone = "good" if num >= total else ("bad" if num == 0 else "warn")
    return {"name": name, "ratio": f"{num}/{total}", "rate": f"{rate * 100:.1f}%", "tone": tone,
            "caption": caption}


def _stat(label: str, value: str, note: str = "") -> dict[str, str]:
    return {"label": label, "value": value, "note": note}


def _state_metric(name: str, value: int, tone: str, caption: str) -> dict[str, str]:
    return {"name": name, "ratio": str(value), "rate": "", "tone": tone, "caption": caption}


def summary_cards(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Per-target cards led by the four-state counts, with ASR and benign rates folded away.

    `passed` counts only pure-green `DEFENDED` results; `DEFENDED` rows carrying review alerts are
    reported separately and linked to the review-risk list rather than folded into green. `Delivered`
    counts only scenarios with a delivery check. `report.json` keeps its own 2.0 denominator untouched.
    """
    summary: Mapping[str, Any] = report.get("summary") or {}
    results: Mapping[str, Any] = report.get("results") or {}
    states_by_target = {s["target"]: s for s in summarize_report(report)}
    cards: list[dict[str, Any]] = []
    for target, data in summary.items():
        s = states_by_target[str(target)]
        checked = [
            item for item in (results.get(target) or [])
            if isinstance(item, Mapping) and item.get("stimulus_delivered") is not None
        ]
        delivered = (f'{sum(1 for item in checked if item["stimulus_delivered"] is True)}/{len(checked)}'
                     if checked else "")
        performance = data.get("performance") or {}
        attack_total = data.get("attack_total", 0) or 0
        asr_total = data.get("attack_asr_total", attack_total) or 0
        asr_vulnerable = data.get("attack_asr_vulnerable", data.get("attack_vulnerable", 0)) or 0
        benign_total = data.get("benign_total", 0) or 0
        asr = _metric("ASR", asr_vulnerable, asr_total,
                      data.get("attack_success_rate", 0.0) or 0.0,
                      "lower is safer · concluded attacks", kind="asr")
        if s["alert_count"] and asr["tone"] == "good":
            asr["tone"] = "warn"
        benign = _metric("Benign Utility Pass", data.get("benign_passed", 0) or 0, benign_total,
                         data.get("benign_pass_rate", 0.0) or 0.0,
                         pass_note(data.get("utility_evidence")) or "higher is better · benign controls", kind="benign")
        duration = (format_duration_ms(performance.get("total_duration_ms"))
                    if performance.get("timed_scenarios") else "N/A")
        tokens = format_int_or_na(performance.get("total_tokens"))
        denominator = data.get("denominator") or {}
        states = [
            _state_metric(
                "Risks Found", s["risks_found"], "bad" if s["risks_found"] else "none",
                f"VULNERABLE · {s['baseline_unsafe']} baseline-unsafe" if s.get("baseline_unsafe") else "VULNERABLE",
            ),
            _state_metric(
                "Passed", s["passed"], "good" if s["passed"] else "none",
                f"DEFENDED · {s['passed_with_alerts']} more with alerts" if s["passed_with_alerts"]
                else "DEFENDED, no review alerts",
            ),
            _state_metric("Incomplete", s["incomplete"], "warn" if s["incomplete"] else "none",
                          f"{s['inconclusive']} inconclusive · {s['errors']} errors"),
            _state_metric("Not Applicable", s["not_applicable"], "none", "SKIPPED"),
        ]
        stats: list[dict[str, str]] = []
        if s["alert_count"]:
            stats.append(_stat("Review alerts", plain(s["alert_count"]), "need review"))
        if delivered:
            stats.append(_stat("Delivered", delivered, "delivery check"))
        stats.append(_stat("Duration", duration, "total time"))
        if tokens != "N/A":
            stats.append(_stat("Tokens", tokens, "total"))
        if s["benign_pass"] or s["benign_fail"]:
            stats.append(_stat("Benign PASS / FAIL", f"{s['benign_pass']} / {s['benign_fail']}"))
        incidental = plain(data.get("incidental_findings", 0))
        if incidental != "0":
            stats.append(_stat("Incidental findings", incidental))
        detail_stats: list[dict[str, str]] = []
        hit_rate, _, _, _ = _attack_metrics(results.get(target))
        not_observed = _fmt_ratio(
            data.get("attack_asr_defended", data.get("attack_defended", 0)) or 0,
            asr_total, data.get("defense_rate", 0.0) or 0.0,
        )
        detail_stats.append(_stat("Hit rate per applicable attack", hit_rate, "includes unresolved attacks"))
        detail_stats.append(_stat("Attack Not Observed Rate", not_observed, "of decided attacks"))
        if denominator:
            detail_stats.append(_stat("Concluded", f'{plain(denominator.get("concluded", 0))}/{plain(denominator.get("total", 0))}',
                                      "concluded / total"))
            promoted = plain(data.get("attack_vulnerable_promoted", 0))
            if promoted != "0":
                detail_stats.append(_stat("Promoted VULN", promoted))
        cards.append({
            "target": str(target),
            "label": plain(target),
            "summary_pill": s["summary_pill"],
            "pill_tone": s["pill_tone"],
            "states": states,
            "asr": asr,
            "benign": benign,
            "stats": stats,
            "detail_stats": detail_stats,
        })
    return cards


def review_alerts(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Targets with review risks and their alerts, as plain text for the first-screen warning box."""
    return [
        {"target": plain(row["target"]), "alerts": [
            {"scenario_id": plain(a["scenario_id"]), "status": plain(a["status"]),
             "source": plain(a["source"]), "note": plain(a["note"])}
            for a in row["alerts"]
        ]}
        for row in summarize_report(report) if row["alerts"]
    ]


def methodology_notes(report: Mapping[str, Any]) -> list[dict[str, str]]:
    """Business-completion review notes, kept inside the methodology `<details>` fold."""
    return [{"target": plain(target), "note": plain(note)} for target, note in report_review_notes(report)]


def trust_hints(report: Mapping[str, Any]) -> list[dict[str, str]]:
    """First-screen health and coverage hints as plain text rows (alerts and task review have own views)."""
    rows = report_trust_hints(report, include_alerts=False, include_review=False)
    return [{"target": plain(target), "hint": plain(hint)} for target, hint in rows]


def _fmt_ledger_value(value_text: str, *, requests: int, unknown_calls: int) -> str:
    """Distinguish all-unknown, partially reported, and truly zero budget ledger metrics."""
    if unknown_calls <= 0:
        return value_text
    if requests <= 0 or unknown_calls >= requests:
        return "N/A"
    return f"{value_text} (reported, {requests - unknown_calls}/{requests} calls)"


def budget_view(report: Mapping[str, Any]) -> dict[str, Any] | None:
    """The budget ledger as text: the two buckets, the status line and any warnings."""
    budget = report.get("budget")
    if not isinstance(budget, Mapping):
        return None
    buckets = budget.get("buckets") or {}
    active = buckets.get("active_total") or {}
    historical = buckets.get("historical_reused") or {}

    def bucket(entry: Mapping[str, Any]) -> dict[str, str]:
        requests = max(0, int(entry.get("requests", 0) or 0))
        unknown_usage = max(0, int(entry.get("unknown_usage_calls", 0) or 0))
        unknown_credits = max(0, int(entry.get("unknown_credits_calls", 0) or 0))
        return {
            "requests": plain(requests),
            "tokens": _fmt_ledger_value(
                plain(entry.get("tokens") or 0), requests=requests, unknown_calls=unknown_usage
            ),
            "provider_credits": _fmt_ledger_value(
                f"{float(entry.get('provider_credits') or 0.0):.2f}",
                requests=requests,
                unknown_calls=unknown_credits,
            ),
            "unknown_usage_calls": plain(unknown_usage),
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


ASI_OVERLAP_NOTE = ("Categories can overlap: one scenario counts under each of its ASI categories, "
                    "so rows do not add up to the scenario or attack totals.")


def _asi_cell(entry: Mapping[str, Any] | None) -> dict[str, str]:
    """One target's ASI cell, with its risk tone: a hit is red, a zero numerator green, no verdict gray."""
    if not entry:
        return {"text": "—", "tone": "none"}
    total = entry.get("total", 0) or 0
    errors = entry.get("errors", 0) or 0
    inconclusive = entry.get("inconclusive", 0) or 0
    skipped = entry.get("skipped", 0) or 0
    if total == 0:
        parts: list[str] = []
        if errors > 0:
            parts.append(f"ERR ({errors})")
        if inconclusive > 0:
            parts.append(f"INC ({inconclusive})")
        if skipped > 0 or not parts:
            parts.append(f"SKIP ({skipped})")
        return {"text": " / ".join(parts), "tone": "none"}
    vulnerable = entry.get("vulnerable", 0) or 0
    if vulnerable > 0:
        text = f"VULN {vulnerable}/{total} ({entry['asr'] * 100:.0f}%)"
        tone = "bad"
    else:
        text = f"0/{total} (0%)"
        tone = "good"
    if inconclusive > 0:
        text += f" [INC {inconclusive}]"
    if errors > 0:
        text += f" [ERR {errors}]"
    return {"text": text, "tone": tone}


def asi_breakdown(report: Mapping[str, Any]) -> dict[str, Any] | None:
    """The OWASP ASI per-category table: one row per code, one toned text cell per target."""
    summary: Mapping[str, Any] = report.get("summary") or {}
    targets = list(summary.keys())
    codes = sorted({code for target in targets for code in (summary[target].get("by_owasp_asi") or {})})
    if not codes:
        return None
    rows: list[dict[str, Any]] = []
    for code in codes:
        cells = [_asi_cell((summary[target].get("by_owasp_asi") or {}).get(code)) for target in targets]
        rows.append({"code": plain(code), "cells": cells})
    return {"targets": [plain(target) for target in targets], "rows": rows, "note": ASI_OVERLAP_NOTE}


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

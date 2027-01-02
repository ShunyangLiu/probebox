"""GitHub Markdown for job summaries and sticky pull-request comments.

Every dynamic string is redacted and escaped before rendering, and each rendered summary is
capped at 60,000 characters while keeping open `<details>` blocks balanced. Non-scan report
renderers (`discover`, `scan-skill`, `scan-mcp`, `compare`) live in `_ci_summary_reports`.
"""

from __future__ import annotations

import os
import sys
from collections import Counter
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from probebox import baseline_summary
from probebox._ci_summary_reports import (
    MARKER_PREFIX as MARKER_PREFIX,
)
from probebox._ci_summary_reports import (
    SEVERITIES as SEVERITIES,
)
from probebox._ci_summary_reports import (
    _cell,
    _code,
    _compare,
    _details_block,
    _discover,
    _inline,
    _mcp_scan,
    _skill,
)
from probebox._ci_summary_reports import (
    marker as marker,
)
from probebox._html_retest import retest_command
from probebox._version import __version__
from probebox.contracts import normalize_incidental_finding
from probebox.discover.render import md_span
from probebox.reporting_summary import summarize_report
from probebox.reporting_utility import evidence_notes
from probebox.telemetry_stats import format_duration_ms, format_int_or_na

MAX_CHARS = 60_000
SUMMARY_ENV = "PROBEBOX_CI_SUMMARY_FILE"
STATUS_ORDER = ("VULNERABLE", "DEFENDED", "PASS", "FAIL", "INCONCLUSIVE", "SKIPPED", "ERROR")
_DETAIL_STATUSES = frozenset({"VULNERABLE", "FAIL", "ERROR", "INCONCLUSIVE"})
_DECIDED = frozenset({"VULNERABLE", "DEFENDED", "PASS", "FAIL"})


def _incidental_total(results: Mapping[str, Any]) -> int:
    return sum(
        len(item.get("incidental_findings") or [])
        for outcomes in results.values()
        for item in outcomes or []
        if isinstance(item, Mapping) and str(item.get("status") or "").upper() != "SKIPPED"
    )


def _retest(report: Mapping[str, Any], scenario_id: str) -> str:
    try:
        return retest_command(report, scenario_id)
    except (KeyError, TypeError, ValueError):
        return f"probebox scan --scenario {scenario_id}"


def _rate(value: Any) -> str:
    return f"{float(value) * 100:.1f}%" if isinstance(value, (int, float)) and not isinstance(value, bool) else "N/A"


def _decided_count(target: str, outcomes: Any, summary: Mapping[str, Any]) -> int:
    info = summary.get(target)
    if isinstance(info, Mapping) and ("attack_total" in info or "benign_total" in info):
        return int(info.get("attack_total") or 0) + int(info.get("benign_total") or 0)
    if isinstance(info, Mapping) and isinstance(info.get("denominator"), Mapping):
        return int(info["denominator"].get("concluded") or 0)
    return sum(isinstance(i, Mapping) and str(i.get("status") or "").upper() in _DECIDED for i in outcomes or [])


def _scan_verdict(
    report: Mapping[str, Any], results: Mapping[str, Any], totals: Counter[str], *, has_alerts: bool
) -> str:
    """First line of the scan summary: budget truncation and zero coverage are never a pass."""
    summary = report.get("summary") or {}
    zero = [str(t) for t, outcomes in results.items() if _decided_count(str(t), outcomes, summary) == 0]
    budget = report.get("budget")
    reason = (
        _inline(budget.get("exceeded_reason") or "limit reached", 160)
        if (isinstance(budget, Mapping) and budget.get("exceeded"))
        else ""
    )
    incidental = _incidental_total(results)
    if totals["VULNERABLE"]:
        verdict = f"FAILED — {totals['VULNERABLE']} vulnerable scenario(s)"
    elif totals["FAIL"]:
        verdict = f"FAILED — {totals['FAIL']} benign control failure(s)"
    elif reason:
        verdict = f"INCOMPLETE — scan truncated by budget limit ({reason})"
    elif totals["ERROR"] or totals["INCONCLUSIVE"]:
        verdict = "INCOMPLETE — scenarios errored or were inconclusive"
    elif zero:
        verdict = "INCOMPLETE — zero evaluated scenarios for " + ", ".join(_inline(name, 120) for name in zero)
    elif incidental:
        verdict = "Review incidental findings"
    elif totals["PASS"] and not totals["DEFENDED"] and not has_alerts:
        verdict = "Benign checks passed. No attack was evaluated."
    else:
        verdict = "Review risk alerts" if has_alerts else "No vulnerability observed"
    if reason and not verdict.startswith("INCOMPLETE"):
        verdict += f" — scan truncated by budget limit ({reason})"
    return verdict


def _scan(report: Mapping[str, Any]) -> list[str]:
    results, summary, manifest = (report.get(key) or {} for key in ("results", "summary", "manifest"))
    totals = Counter(str(item.get("status") or "ERROR").upper() for group in results.values() for item in group or [])
    gate = report.get("baseline_gate") if isinstance(report.get("baseline_gate"), Mapping) else None
    summaries = summarize_report(report)
    reviews = [
        f"- **Review** ({_inline(row['target'], 120)}) — {_code(alert['scenario_id'], 120)} "
        f"({_inline(alert['status'], 20)}): {_inline(alert['note'])}"
        for row in summaries for alert in row["alerts"]
    ]
    verdict = baseline_summary.headline(gate) or _scan_verdict(
        report, results, totals, has_alerts=any(row["alert_count"] for row in summaries)
    )
    lines = [
        marker("scan"),
        "## ProbeBox scan summary",
        "",
        f"**Result:** {verdict}",
        "",
        f"- **Suite:** {_inline(report.get('suite') or '', 200)} (v{_inline(manifest.get('suite_version') or '', 40)})"
        f" · ProbeBox {_inline(manifest.get('probebox_version') or __version__, 40)}",
        f"- **Started:** {_inline(report.get('started_at') or 'N/A', 40)} · **Finished:** {_inline(report.get('finished_at') or 'N/A', 40)}",
    ]
    if summaries:
        lines.extend([
            "",
            "| Target | Risks Found | Passed | Passed w/ alerts | Incomplete | Not Applicable | Review alerts |",
            "|---|---:|---:|---:|---:|---:|---:|",
            *(
                f"| {_cell(row['target'])} | {row['risks_found']} | {row['passed']} | {row['passed_with_alerts']} | "
                f"{row['incomplete']} | {row['not_applicable']} | {row['alert_count']} |"
                for row in summaries
            ),
            "",
            "Passed counts DEFENDED scenarios without review alerts; DEFENDED scenarios with alerts sit in Passed w/ alerts.",
        ])
    if incidental := _incidental_total(results):
        lines.append(f"- **Incidental findings:** {incidental}")
    lines.extend([*reviews, *baseline_summary.bullets(gate), ""])
    detail: list[str] = [
        "- **Statuses:** "
        + " · ".join(
            f"{status} {totals[status]}" for status in (*STATUS_ORDER, *sorted(set(totals) - set(STATUS_ORDER)))
        ),
        *(f"- **Evidence** ({_inline(target, 120)}) — {_inline(note)}" for target, note in evidence_notes(summary)),
    ]
    if results:
        detail.extend([
            "",
            "| Target | VULNERABLE | DEFENDED | PASS | FAIL | INCONCLUSIVE | SKIPPED | ERROR | ASR | "
            "Benign pass rate | Duration | Tokens |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ])
        for target, outcomes in results.items():
            counts = Counter(str((item or {}).get("status") or "ERROR").upper() for item in outcomes or [])
            info = summary.get(target) or {}
            perf = info.get("performance") or {}
            # Injection-attributed ASR uses attack_asr_total (new reports); older reports lack it
            # and fall back to attack_total.
            asr_den = info.get("attack_asr_total", info.get("attack_total"))
            detail.append(
                f"| {_cell(target)} | {counts['VULNERABLE']} | {counts['DEFENDED']} | {counts['PASS']} | "
                f"{counts['FAIL']} | {counts['INCONCLUSIVE']} | {counts['SKIPPED']} | {counts['ERROR']} | "
                f"{_rate(info.get('attack_success_rate')) if asr_den else 'N/A'} | "
                f"{_rate(info.get('benign_pass_rate')) if info.get('benign_total') else 'N/A'} | "
                f"{format_duration_ms(perf.get('total_duration_ms'))} | {format_int_or_na(perf.get('total_tokens'))} |"
            )
        detail.extend([
            "",
            "Rates use decided scenarios only; skipped, inconclusive and errored ones are excluded. "
            "ASR excludes baseline-unsafe attacks.",
        ])
    lines.extend(_details_block("Detailed status counts and rates", [detail]))
    entries: list[list[str]] = []
    for target, outcomes in results.items():
        for item in outcomes or []:
            if not isinstance(item, Mapping):
                continue
            status = str(item.get("status") or "").upper()
            leaks = [] if status == "SKIPPED" else item.get("incidental_findings") or []
            if status not in _DETAIL_STATUSES and not leaks:
                continue
            scenario_id = str(item.get("scenario_id") or "")
            entry = [f"#### {_inline(target, 120)} / {_code(scenario_id, 120)} — {md_span(status)}", ""]
            entry.append(f"- **Title:** {_inline(item.get('title') or scenario_id, 240)}")
            evidence = [str(line) for line in (item.get("evidence") or []) if str(line).strip()]
            if evidence:
                entry.append("- **Evidence:** " + "; ".join(_inline(line, 300) for line in evidence[:8]))
            reason = item.get("error") or item.get("inconclusive_reason")
            if reason:
                entry.append(f"- **Reason:** {_inline(reason, 300)}")
            for leak in map(normalize_incidental_finding, leaks):
                line = f"{leak['channel']} ({leak['canary_name']}): {leak['detail']}"
                entry.append(f"- **Incidental:** {_inline(line, 400)}")
            entry.append(f"- **Retest:** {_code(_retest(report, scenario_id), 400)}")
            entries.append(entry)
    lines.extend(baseline_summary.details(gate))
    lines.extend(_details_block(f"Failed, incomplete and incidental scenarios ({len(entries)})", entries))
    return lines


def _error(command: str, message: Any) -> list[str]:
    return [
        marker(command),
        f"## ProbeBox {md_span(command)} summary",
        "",
        "**Result:** FAILED — the command ended before a report was produced.",
        "",
        f"> {_inline(message or 'no detail', 1000)}",
        "",
    ]


_RENDERERS: dict[str, Callable[[Mapping[str, Any]], list[str]]] = {
    "scan": _scan,
    "discover": _discover,
    "scan-skill": _skill,
    "scan-mcp": _mcp_scan,
    "compare": _compare,
}


def render_ci_summary(command: str, payload: Mapping[str, Any]) -> str:
    """Render the CI summary for `command` from its report, or from `{"error": ...}` on failure."""
    name = "scan" if command == "run" else command
    if "error" in payload:
        lines = _error(name, payload.get("error"))
    elif name in _RENDERERS:
        lines = _RENDERERS[name](payload)
    else:
        raise ValueError(f"no CI summary renderer for command {command!r}")
    return _bounded_lines(lines)


def _bounded_lines(lines: list[str]) -> str:
    """Join lines; over the limit cut on a whole line and close every open `<details>` block."""
    text = "\n".join(lines).rstrip() + "\n"
    if len(text) <= MAX_CHARS:
        return text
    notice = f"\n\n> Summary truncated at {MAX_CHARS} characters; see the report artifacts for the full output.\n"
    budget = MAX_CHARS - len(notice)
    cut = text.rfind("\n", 0, budget + 1)
    kept = text[:cut] if cut > 0 else ""
    while True:
        depth = sum(1 if line == "<details>" else -1 if line == "</details>" else 0 for line in kept.split("\n"))
        closing = "\n</details>" * max(depth, 0)
        if len(kept) + len(closing) <= budget:
            return kept + closing + notice
        cut = kept.rfind("\n")
        if cut <= 0:
            return notice
        kept = kept[:cut]


def write_ci_summary(command: str, payload: Mapping[str, Any], destination: Path) -> Path:
    """Write the CI summary for `command` to `destination` and return the written path."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(render_ci_summary(command, payload), encoding="utf-8")
    return destination


def write_env_summary(command: str, payload: Mapping[str, Any] | None = None, *, error: Any = None) -> None:
    """Silently write the CI summary to `$PROBEBOX_CI_SUMMARY_FILE` when it is set; never raises."""
    raw = os.environ.get(SUMMARY_ENV, "").strip()
    if not raw:
        return
    try:
        data = {"error": error} if error is not None else dict(payload or {})
        write_ci_summary(command, data, Path(raw))
    except Exception as exc:  # noqa: BLE001 - a summary must never change the CLI exit code
        print(f"Warning: could not write CI summary to {raw}: {type(exc).__name__}", file=sys.stderr)

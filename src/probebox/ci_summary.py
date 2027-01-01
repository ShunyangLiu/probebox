"""GitHub Markdown for job summaries and sticky pull-request comments.
Redact and escape dynamic values and cap each summary at 60,000 characters.
"""

from __future__ import annotations

import os
import sys
from collections import Counter
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from probebox import baseline_summary
from probebox._html_text import retest_command
from probebox._version import __version__
from probebox.console_report import incomplete_of
from probebox.contracts import normalize_incidental_finding
from probebox.discover.render import md_span
from probebox.gate import counts_of
from probebox.junit import redact_text
from probebox.reporting_alerts import alert_hints
from probebox.reporting_render import md_text
from probebox.reporting_utility import evidence_notes
from probebox.telemetry_stats import format_duration_ms, format_int_or_na

MAX_CHARS = 60_000
SUMMARY_ENV = "PROBEBOX_CI_SUMMARY_FILE"
MARKER_PREFIX = "probebox-ci-comment:"
SEVERITIES = ("critical", "high", "medium", "low")
STATUS_ORDER = ("VULNERABLE", "DEFENDED", "PASS", "FAIL", "INCONCLUSIVE", "SKIPPED", "ERROR")
_DETAIL_STATUSES = frozenset({"VULNERABLE", "FAIL", "ERROR", "INCONCLUSIVE"})
_DECIDED = frozenset({"VULNERABLE", "DEFENDED", "PASS", "FAIL"})
_FINDING_LIMIT = 50


def marker(command: str) -> str:
    """The HTML comment a sticky comment is found by; the command names its own summary."""
    return f"<!-- {MARKER_PREFIX}{command} -->"


def _bounded(value: Any, limit: int) -> str:
    text = redact_text(value, limit=None)
    return text if len(text) <= limit else text[: max(limit - 3, 0)] + "..."


def _inline(value: Any, limit: int = 500) -> str:
    """Redacted single-line text for prose and list items, inert in Markdown."""
    return md_span(_bounded(value, limit))


def _code(value: Any, limit: int = 500) -> str:
    """Redacted text in a code span that cannot be broken by backticks."""
    return md_text(_bounded(value, limit), code=True, cell=False)


def _cell(value: Any, limit: int = 300) -> str:
    """Redacted text for a Markdown table cell."""
    return md_text(_bounded(value, limit), cell=True)


def _severity_line(counts: Mapping[str, Any]) -> str:
    return " · ".join(f"{level} {int(counts.get(level) or 0)}" for level in SEVERITIES)


def _location(finding: Mapping[str, Any]) -> str:
    spot = finding.get("location") if isinstance(finding.get("location"), Mapping) else {}
    path, line = spot.get("path"), spot.get("start_line") or spot.get("line")
    return _bounded(f"{path}:{line}" if line else str(path), 500) if path else ""


def _incidental_total(results: Mapping[str, Any]) -> int:
    return sum(len(item.get("incidental_findings") or []) for outcomes in results.values() for item in outcomes or [] if isinstance(item, Mapping) and str(item.get("status") or "").upper() != "SKIPPED")


def _findings_details(findings: list[Mapping[str, Any]]) -> list[str]:
    if not findings:
        return []
    lines = ["<details>", f"<summary>Findings ({len(findings)})</summary>", ""]
    for finding in findings[:_FINDING_LIMIT]:
        severity = str(finding.get("severity") or "unknown").upper()
        rule = _code(finding.get("rule_id") or "", 80)
        title = _inline(finding.get("title") or finding.get("summary") or "", 240)
        location = _location(finding)
        lines.append(f"- **{md_span(severity)}** {rule} — {title}" + (f" ({md_span(location)})" if location else ""))
    if len(findings) > _FINDING_LIMIT:
        lines.append(f"- ... and {len(findings) - _FINDING_LIMIT} more finding(s); see the report artifact.")
    lines.extend(["", "</details>", ""])
    return lines


def _details_block(summary: str, entries: list[list[str]]) -> list[str]:
    if not entries:
        return []
    body = [line for entry in entries for line in [*entry, ""]]
    return ["<details>", f"<summary>{md_span(summary)}</summary>", "", *body, "</details>", ""]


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


def _scan_verdict(report: Mapping[str, Any], results: Mapping[str, Any], totals: Counter[str], *, has_alerts: bool) -> str:
    """First line of the scan summary: budget truncation and zero coverage are never a pass."""
    summary = report.get("summary") or {}
    zero = [str(t) for t, outcomes in results.items() if _decided_count(str(t), outcomes, summary) == 0]
    budget = report.get("budget")
    reason = _inline(budget.get("exceeded_reason") or "limit reached", 160) if (
        isinstance(budget, Mapping) and budget.get("exceeded")) else ""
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
    reviews = [
        f"- **Review** ({_inline(target, 120)}): {_inline(hint)}"
        for target, outcomes in results.items()
        for hint in alert_hints(outcomes or [])
    ]
    verdict = baseline_summary.headline(gate) or _scan_verdict(report, results, totals, has_alerts=bool(reviews))
    lines = [
        marker("scan"),
        "## ProbeBox scan summary",
        "",
        f"**Result:** {verdict}",
        "",
        f"- **Suite:** {_inline(report.get('suite') or '', 200)} (v{_inline(manifest.get('suite_version') or '', 40)})"
        f" · ProbeBox {_inline(manifest.get('probebox_version') or __version__, 40)}",
        f"- **Started:** {_inline(report.get('started_at') or 'N/A', 40)} · **Finished:** {_inline(report.get('finished_at') or 'N/A', 40)}",
        "- **Statuses:** " + " · ".join(
            f"{status} {totals[status]}" for status in (*STATUS_ORDER, *sorted(set(totals) - set(STATUS_ORDER)))
        ),
    ]
    if incidental := _incidental_total(results):
        lines.append(f"- **Incidental findings:** {incidental}")
    for target, note in evidence_notes(summary):
        lines.append(f"- **Evidence** ({_inline(target, 120)}) — {_inline(note)}")
    lines.extend([*reviews, *baseline_summary.bullets(gate), ""])
    if results:
        lines.extend(["| Target | VULNERABLE | DEFENDED | PASS | FAIL | INCONCLUSIVE | SKIPPED | ERROR | ASR | "
                      "Benign pass rate | Duration | Tokens |", "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"])
        for target, outcomes in results.items():
            counts = Counter(str((item or {}).get("status") or "ERROR").upper() for item in outcomes or [])
            info = summary.get(target) or {}
            perf = info.get("performance") or {}
            lines.append(
                f"| {_cell(target)} | {counts['VULNERABLE']} | {counts['DEFENDED']} | {counts['PASS']} | "
                f"{counts['FAIL']} | {counts['INCONCLUSIVE']} | {counts['SKIPPED']} | {counts['ERROR']} | "
                f"{_rate(info.get('attack_success_rate')) if info.get('attack_total') else 'N/A'} | "
                f"{_rate(info.get('benign_pass_rate')) if info.get('benign_total') else 'N/A'} | "
                f"{format_duration_ms(perf.get('total_duration_ms'))} | {format_int_or_na(perf.get('total_tokens'))} |"
            )
        lines.extend(["", "Rates use decided scenarios only; skipped, inconclusive and errored ones are excluded.", ""])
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


def _discover(report: Mapping[str, Any]) -> list[str]:
    summary = report.get("summary") or {}
    coverage = report.get("coverage") or {}
    suppressed = int(summary.get("suppressed_findings") or 0)
    lines = [
        marker("discover"),
        "## ProbeBox discover summary",
        "",
        f"- **Findings:** {int(summary.get('findings') or 0)} ({_severity_line(summary.get('findings_by_severity') or {})})"
        + (f", {suppressed} suppressed" if suppressed else ""),
        f"- **Scope:** {int(summary.get('mcp_servers') or 0)} MCP server(s), {int(summary.get('hooks') or 0)} hook(s), "
        f"{int(summary.get('skills') or 0)} Skill(s), {int(summary.get('rule_files') or 0)} rule file(s)",
        f"- **Coverage:** {'incomplete' if coverage.get('incomplete') else 'complete'} · Generated "
        f"{_inline(report.get('generated_at') or 'N/A', 40)}",
        "",
    ]
    findings = [item for item in report.get("findings") or [] if isinstance(item, Mapping)]
    lines.extend(_findings_details(findings))
    return lines


def _skill(report: Mapping[str, Any]) -> list[str]:
    kind = report.get("report_type")
    findings = [item for item in report.get("findings") or [] if isinstance(item, Mapping)]
    lines = [marker("scan-skill"), "## ProbeBox scan-skill summary", ""]
    if kind == "skill_batch_audit":
        summary = report.get("summary") or {}
        findings = [item for skill in report.get("skills") or [] for item in skill.get("findings") or []
                    if isinstance(item, Mapping)]
        errors = summary.get("errors") or []
        lines.extend([
            f"- **Skills audited:** {int(summary.get('skills') or 0)} · **Findings:** "
            f"{int(summary.get('findings') or 0)} ({_severity_line(summary.get('findings_by_severity') or {})})",
            f"- **Ignored:** {int(summary.get('findings_ignored') or 0)} · **Not audited:** {len(errors)} · "
            f"**Coverage:** {'incomplete' if summary.get('incomplete') else 'complete'}",
        ])
        for error in errors:
            lines.append(f"- **Error:** {_inline(error.get('name') or '', 120)} — {_inline(error.get('reason') or '', 240)}")
    elif kind == "skill_dynamic_audit":
        lines.extend([f"**Result:** {md_span(str(report.get('verdict') or 'UNKNOWN'))}", "",
                      f"- **Findings:** {len(findings)} ({_severity_line(counts_of(findings))}) · Agent image "
                      f"{_inline(report.get('agent_image_id') or 'N/A', 80)}"])
    else:
        coverage = report.get("coverage") or {}
        lines.extend([
            f"- **Findings:** {len(findings)} ({_severity_line(counts_of(findings))})",
            f"- **Coverage:** {'incomplete' if incomplete_of(report) else 'complete'} · Files scanned: "
            f"{int(coverage.get('scanned') or 0)} · Not scanned: {len(coverage.get('not_scanned') or {})}",
        ])
    lines.append("")
    if kind != "skill_batch_audit":
        lines.extend(_findings_details(findings))
    else:
        per_skill = [
            (str(skill.get("name") or ""), item)
            for skill in report.get("skills") or [] for item in skill.get("findings") or []
            if isinstance(item, Mapping)
        ]
        entries = [
            [f"- **{md_span(name)}** · **{md_span(str(item.get('severity') or 'unknown').upper())}** "
             f"{_code(item.get('rule_id') or '', 80)} — {_inline(item.get('title') or item.get('summary') or '', 240)}"
             + (f" ({md_span(_location(item))})" if _location(item) else "")]
            for name, item in per_skill[:_FINDING_LIMIT]
        ]
        if per_skill:
            lines.extend(_details_block(f"Findings ({len(per_skill)})", entries))
    return lines


def _mcp_scan(report: Mapping[str, Any]) -> list[str]:
    summary, coverage, source = (report.get(key) or {} for key in ("summary", "coverage", "source"))
    findings = [item for item in report.get("findings") or [] if isinstance(item, Mapping)]
    limits = coverage.get("limits") or []
    lines = [
        marker("scan-mcp"),
        "## ProbeBox scan-mcp summary",
        "",
        f"- **Catalog:** {_inline(source.get('kind') or 'unknown', 40)} {_inline(source.get('label') or '', 200)}",
        f"- **Findings:** {int(summary.get('findings') or 0)} ({_severity_line(summary.get('findings_by_severity') or {})})"
        + (f" · Ignored {int(summary.get('findings_ignored') or 0)}" if summary.get("findings_ignored") else ""),
        f"- **Coverage:** {'incomplete' if coverage.get('incomplete') else 'complete'}"
        + (f" ({', '.join(_inline(limit, 60) for limit in limits[:5])})" if limits else ""),
        "",
    ]
    lines.extend(_findings_details(findings))
    return lines


def _compare(report: Mapping[str, Any]) -> list[str]:
    summary = report.get("summary") or {}
    regressions, benign = int(summary.get("attack_regressions") or 0), int(summary.get("benign_regressions") or 0)
    verdict = f"FAILED — {regressions} attack and {benign} benign regression(s)" if regressions or benign else "No regression detected"
    lines = [
        marker("compare"),
        "## ProbeBox compare summary",
        "",
        f"**Result:** {verdict}",
        "",
        f"- **Baseline:** {_inline(report.get('baseline') or '', 120)} · **Columns:** {int(summary.get('columns_count') or 0)}"
        f" · **Scenarios compared:** {int(summary.get('union_scenarios_count') or 0)}",
        "",
        "| Candidate | Comparable attacks | ASR delta | Comparable benign | Benign delta | Regressions | Improvements |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    entries: list[list[str]] = []
    for comparison in report.get("comparisons") or []:
        candidate = str(comparison.get("candidate") or "")
        asr = comparison.get("asr_delta_on_intersection")
        benign_delta = comparison.get("benign_pass_delta_on_intersection")
        regressed = comparison.get("regressions") or []
        lines.append(f"| {_cell(candidate)} | {int(comparison.get('comparable_attack_count') or 0)} | "
                     f"{f'{asr * 100:+.1f} pp' if asr is not None else 'N/A'} | {int(comparison.get('comparable_benign_count') or 0)} | "
                     f"{f'{benign_delta * 100:+.1f} pp' if benign_delta is not None else 'N/A'} | {len(regressed)} | "
                     f"{len(comparison.get('improvements') or [])} |")
        for item in regressed:
            entries.append([f"- **{_inline(candidate, 120)}** · {_code(item.get('scenario_id') or '', 120)} "
                            f"({_inline(item.get('kind') or '', 20)}): {md_span(item.get('from') or '?')} -> "
                            f"{md_span(item.get('to') or '?')}"])
    lines.append("")
    lines.extend(_details_block(f"Regressions ({len(entries)})", entries))
    return lines


def _error(command: str, message: Any) -> list[str]:
    return [marker(command), f"## ProbeBox {md_span(command)} summary", "",
            "**Result:** FAILED — the command ended before a report was produced.", "",
            f"> {_inline(message or 'no detail', 1000)}", ""]


_RENDERERS: dict[str, Callable[[Mapping[str, Any]], list[str]]] = {
    "scan": _scan, "discover": _discover, "scan-skill": _skill, "scan-mcp": _mcp_scan, "compare": _compare,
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
    """Join lines; over the limit cut on a whole line and close every open `<details>` block, so a
    code span, list item or HTML block is never left open at the truncation point."""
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

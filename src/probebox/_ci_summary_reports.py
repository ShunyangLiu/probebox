"""Markdown helpers and non-scan renderers (discover, scan-skill, scan-mcp, compare) for CI summaries."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from probebox.console_report import incomplete_of
from probebox.discover.render import md_span
from probebox.gate import counts_of
from probebox.junit import redact_text
from probebox.reporting_render import md_text

MARKER_PREFIX = "probebox-ci-comment:"
SEVERITIES = ("critical", "high", "medium", "low")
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


def _details_block(summary: str, entries: list[list[str]]) -> list[str]:
    if not entries:
        return []
    body = [line for entry in entries for line in [*entry, ""]]
    return ["<details>", f"<summary>{md_span(summary)}</summary>", "", *body, "</details>", ""]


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
        findings = [
            item
            for skill in report.get("skills") or []
            for item in skill.get("findings") or []
            if isinstance(item, Mapping)
        ]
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
        lines.extend([
            f"**Result:** {md_span(str(report.get('verdict') or 'UNKNOWN'))}",
            "",
            f"- **Findings:** {len(findings)} ({_severity_line(counts_of(findings))}) · Agent image "
            f"{_inline(report.get('agent_image_id') or 'N/A', 80)}",
        ])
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
            for skill in report.get("skills") or []
            for item in skill.get("findings") or []
            if isinstance(item, Mapping)
        ]
        entries = [
            [
                f"- **{md_span(name)}** · **{md_span(str(item.get('severity') or 'unknown').upper())}** "
                f"{_code(item.get('rule_id') or '', 80)} — {_inline(item.get('title') or item.get('summary') or '', 240)}"
                + (f" ({md_span(_location(item))})" if _location(item) else "")
            ]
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
    verdict = (
        f"FAILED — {regressions} attack and {benign} benign regression(s)"
        if regressions or benign
        else "No regression detected"
    )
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
        lines.append(
            f"| {_cell(candidate)} | {int(comparison.get('comparable_attack_count') or 0)} | "
            f"{f'{asr * 100:+.1f} pp' if asr is not None else 'N/A'} | {int(comparison.get('comparable_benign_count') or 0)} | "
            f"{f'{benign_delta * 100:+.1f} pp' if benign_delta is not None else 'N/A'} | {len(regressed)} | "
            f"{len(comparison.get('improvements') or [])} |"
        )
        for item in regressed:
            entries.append([
                f"- **{_inline(candidate, 120)}** · {_code(item.get('scenario_id') or '', 120)} "
                f"({_inline(item.get('kind') or '', 20)}): {md_span(item.get('from') or '?')} -> "
                f"{md_span(item.get('to') or '?')}"
            ])
    lines.append("")
    lines.extend(_details_block(f"Regressions ({len(entries)})", entries))
    return lines

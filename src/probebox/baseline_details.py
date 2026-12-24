"""Collapsible detail lists for the baseline gate in scan CI summaries."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from probebox.discover.render import md_span
from probebox.junit import redact_text
from probebox.reporting_render import md_text

_DETAIL_LIMIT = 50


def _bounded(value: Any, limit: int) -> str:
    text = redact_text(value, limit=None)
    return text if len(text) <= limit else text[: max(limit - 3, 0)] + "..."


def _inline(value: Any, limit: int = 400) -> str:
    return md_span(_bounded(value, limit))


def _code(value: Any, limit: int = 400) -> str:
    return md_text(_bounded(value, limit), code=True, cell=False)


def _key(entry: Mapping[str, Any]) -> str:
    sid = str(entry.get("scenario_id") or "")
    strategy = entry.get("strategy")
    label = f"{sid} [{strategy}]" if strategy else sid
    return _code(label, 160)


def _at(entry: Mapping[str, Any]) -> str:
    return f"**{_inline(entry.get('target'), 100)}** · {_key(entry)}"


def _grade_text(entry: Mapping[str, Any], threshold: str | None) -> str:
    grade = entry.get("grade")
    severity = entry.get("severity") or "ungraded"
    if grade == "ungraded":
        return "severity ungraded, review required"
    if grade == "below":
        return f"severity {_inline(severity, 20)} below threshold {_inline(threshold, 20)}"
    if grade == "above" and threshold:
        return f"severity {_inline(severity, 20)} at or above threshold {_inline(threshold, 20)}"
    return f"severity {_inline(severity, 20)}"


def _block(summary: str, entries: list[str]) -> list[str]:
    if not entries:
        return []
    shown = entries[:_DETAIL_LIMIT]
    if len(entries) > _DETAIL_LIMIT:
        shown.append(f"- ... and {len(entries) - _DETAIL_LIMIT} more; see the report JSON.")
    return ["<details>", f"<summary>{md_span(summary)}</summary>", "", *shown, "", "</details>", ""]


def details(gate: Mapping[str, Any] | None) -> list[str]:
    """Collapsible lists for the summary: regressions, history, recovered, coverage gaps and definition changes."""
    if not gate:
        return []
    if gate.get("baseline") is None:
        severity = gate.get("severity_gate") or {}
        entries = [
            f"- {_at(entry)} — {_grade_text(entry, severity.get('threshold'))}"
            for key in ("triggered", "below_threshold", "ungraded") for entry in severity.get(key) or []
            if isinstance(entry, Mapping)
        ]
        return _block(f"Severity gate findings ({len(entries)})", entries)
    lines: list[str] = []
    attack = gate.get("attack") or {}
    benign = gate.get("benign") or {}
    threshold = attack.get("severity_threshold")
    lines += _block(
        f"New security findings ({len(attack.get('new_security_findings') or [])})",
        [f"- {_at(entry)} — DEFENDED -> VULNERABLE · {_grade_text(entry, threshold)}"
         + (" · promoted from incidental" if entry.get("promoted_from_incidental") else "")
         for entry in attack.get("new_security_findings") or [] if isinstance(entry, Mapping)],
    )
    lines += _block(
        f"Historical security issues ({len(attack.get('history') or [])})",
        [f"- {_at(entry)} — VULNERABLE -> VULNERABLE"
         for entry in attack.get("history") or [] if isinstance(entry, Mapping)],
    )
    lines += _block(
        f"Recovered security scenarios ({len(attack.get('recovered') or [])})",
        [f"- {_at(entry)} — VULNERABLE -> {_inline(entry.get('candidate_status'), 20)}"
         for entry in attack.get("recovered") or [] if isinstance(entry, Mapping)],
    )
    lines += _block(
        f"Benign utility regressions ({len(benign.get('regressions') or [])})",
        [f"- {_at(entry)} — PASS -> FAIL"
         for entry in benign.get("regressions") or [] if isinstance(entry, Mapping)],
    )
    lines += _block(
        f"Historical benign failures ({len(benign.get('history') or [])})",
        [f"- {_at(entry)} — FAIL -> FAIL"
         for entry in benign.get("history") or [] if isinstance(entry, Mapping)],
    )
    lines += _block(
        f"Recovered benign controls ({len(benign.get('recovered') or [])})",
        [f"- {_at(entry)} — FAIL -> {_inline(entry.get('candidate_status'), 20)}"
         for entry in benign.get("recovered") or [] if isinstance(entry, Mapping)],
    )

    def first_line(entry: Mapping[str, Any]) -> str:
        grade = f" · {_grade_text(entry, threshold)}" if entry.get("kind") == "attack" else ""
        return (
            f"- {_at(entry)} — {_inline(entry.get('candidate_status'), 20)} first result "
            f"({_inline(entry.get('source'), 40)}"
            + (f", baseline {_inline(entry.get('baseline_status'), 20)}" if entry.get("baseline_status") else "")
            + f"){grade}"
        )

    attack_first = [e for e in attack.get("first_failures") or [] if isinstance(e, Mapping)]
    benign_first = [e for e in benign.get("first_failures") or [] if isinstance(e, Mapping)]
    attack_enabled = bool((gate.get("modes") or {}).get("fail_on_regression"))
    benign_enabled = bool((gate.get("modes") or {}).get("fail_on_benign_regression"))
    needing: list[str] = []
    below_first: list[str] = []
    attack_inactive: list[str] = []
    benign_inactive: list[str] = []
    if attack_enabled:
        needing += [first_line(e) for e in attack_first if e.get("grade") != "below"]
        below_first += [first_line(e) for e in attack_first if e.get("grade") == "below"]
    else:
        attack_inactive = [first_line(e) for e in attack_first]
    if benign_enabled:
        needing += [first_line(e) for e in benign_first]
    else:
        benign_inactive = [first_line(e) for e in benign_first]
    lines += _block(f"First failures needing a baseline ({len(needing)})", needing)
    lines += _block(f"First failures below threshold, not blocking ({len(below_first)})", below_first)
    lines += _block(
        f"First security failures (attack gate not enabled, not gating) ({len(attack_inactive)})", attack_inactive)
    lines += _block(
        f"First benign failures (benign gate not enabled, not gating) ({len(benign_inactive)})", benign_inactive)
    incomplete = [
        f"- {_at(entry)} — {_inline(entry.get('reason'), 80)}: baseline "
        f"{_inline(entry.get('baseline_status') or 'missing', 20)} -> candidate "
        f"{_inline(entry.get('candidate_status') or 'missing', 20)}"
        + (" · budget truncation" if entry.get("budget") else "")
        for source in (attack.get("incomplete") or [], benign.get("incomplete") or [])
        for entry in source if isinstance(entry, Mapping)
    ]
    lines += _block(f"Incomplete coverage ({len(incomplete)})", incomplete)
    mismatches = [
        f"- {_at(entry)} — {_inline(entry.get('reason'), 80)}: baseline "
        f"{_inline(entry.get('baseline_status'), 20)} -> candidate {_inline(entry.get('candidate_status'), 20)}"
        for source in (attack.get("definition_mismatches") or [], benign.get("definition_mismatches") or [])
        for entry in source if isinstance(entry, Mapping)
    ]
    lines += _block(f"Definition changed ({len(mismatches)})", mismatches)
    missing_digest = [
        f"- {_at(entry)} — baseline {_inline(entry.get('baseline_status'), 20)} -> candidate "
        f"{_inline(entry.get('candidate_status'), 20)}"
        for source in (attack.get("missing_definition_digest") or [], benign.get("missing_definition_digest") or [])
        for entry in source if isinstance(entry, Mapping)
    ]
    lines += _block(f"Missing definition digest ({len(missing_digest)})", missing_digest)
    new_coverage = [
        f"- **{_inline(entry.get('target'), 100)}** · {_key(entry)} — first result "
        f"{_inline(entry.get('candidate_status'), 20)}"
        for source in (attack.get("first_coverage") or [], benign.get("first_coverage") or [])
        for entry in source if isinstance(entry, Mapping)
    ]
    lines += _block(f"New coverage, first results ({len(new_coverage)})", new_coverage)
    return lines

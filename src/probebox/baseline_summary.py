"""Headline, bullets and details for the baseline gate in scan CI summaries (Job Summary and PR comment)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from probebox.baseline_report import UNKNOWN_COMMIT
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


def _items(mapping: Mapping[str, Any], key: str) -> list[dict[str, Any]]:
    return [item for item in mapping.get(key) or [] if isinstance(item, Mapping)]


def _non_budget(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [item for item in items if not item.get("budget")]


def _budget(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [item for item in items if item.get("budget")]


def _parts(gate: Mapping[str, Any]) -> list[str]:
    """One phrase per triggered reason, code 1 and code 2 both included."""
    modes = gate.get("modes") or {}
    attack = gate.get("attack") or {}
    benign = gate.get("benign") or {}
    severity = gate.get("severity_gate") or {}
    parts: list[str] = []
    if modes.get("fail_on_regression"):
        threshold = attack.get("severity_threshold")
        if attack.get("proven_regressions"):
            suffix = f" at or above severity {_inline(threshold, 20)}" if threshold else ""
            parts.append(f"{attack['proven_regressions']} new security finding(s){suffix}")
        if attack.get("ungraded_regressions"):
            parts.append(f"{attack['ungraded_regressions']} ungraded new security finding(s) need review")
        if attack.get("first_failures_blocking"):
            parts.append(f"{attack['first_failures_blocking']} security first failure(s) need a baseline")
        if attack.get("first_failures_ungraded"):
            parts.append(f"{attack['first_failures_ungraded']} ungraded security first failure(s) need review")
        definition_issues = len(_items(attack, "definition_mismatches")) + len(
            _items(attack, "missing_definition_digest"))
        if definition_issues:
            parts.append(f"{definition_issues} security scenario definition issue(s)")
        if attack.get("targets_only_in_baseline"):
            parts.append(f"{len(attack['targets_only_in_baseline'])} baseline target(s) missing")
        if attack.get("zero_comparable") and attack.get("reasons"):
            parts.append("zero comparable security scenarios")
        incomplete = _non_budget(_items(attack, "incomplete"))
        if incomplete:
            parts.append(f"{len(incomplete)} incomplete security scenario(s)")
    if modes.get("fail_on_benign_regression"):
        if benign.get("regressions"):
            parts.append(f"{len(benign['regressions'])} benign utility regression(s)")
        if benign.get("first_failures"):
            parts.append(f"{len(benign['first_failures'])} benign first failure(s) need a baseline")
        definition_issues = len(_items(benign, "definition_mismatches")) + len(
            _items(benign, "missing_definition_digest"))
        if definition_issues:
            parts.append(f"{definition_issues} benign scenario definition issue(s)")
        if benign.get("targets_only_in_baseline"):
            parts.append(f"{len(benign['targets_only_in_baseline'])} baseline target(s) missing")
        if benign.get("zero_comparable") and benign.get("reasons"):
            parts.append("zero comparable benign scenarios")
        incomplete = _non_budget(_items(benign, "incomplete"))
        if incomplete:
            parts.append(f"{len(incomplete)} incomplete benign scenario(s)")
    if severity.get("enabled") and severity.get("scope") == "all":
        threshold = severity.get("threshold")
        if severity.get("triggered"):
            parts.append(f"{len(severity['triggered'])} finding(s) at or above severity {_inline(threshold, 20)}")
        if severity.get("ungraded"):
            parts.append(f"{len(severity['ungraded'])} ungraded finding(s) need review")
    return parts


def headline(gate: Mapping[str, Any] | None) -> str:
    """The first line of the scan summary when a baseline or severity gate evaluated the report."""
    if not gate:
        return ""
    modes = gate.get("modes") or {}
    attack = gate.get("attack") or {}
    benign = gate.get("benign") or {}
    severity = gate.get("severity_gate") or {}
    code = int(gate.get("exit_code") or 0)
    if gate.get("baseline") is None:
        threshold = severity.get("threshold")
        if code == 1:
            return f"FAILED — {len(severity.get('triggered') or [])} security finding(s) at or above severity {_inline(threshold, 20)}"
        if code == 2:
            return f"FAILED — {len(severity.get('ungraded') or [])} ungraded security finding(s) need review"
        return f"Severity gate passed — 0 finding(s) at or above severity {_inline(threshold, 20)}"
    if modes.get("observe_only"):
        parts = [
            f"{len(attack.get('new_security_findings') or [])} new security finding(s)",
            f"{len(attack.get('history') or [])} historical issue(s)",
            f"{len(attack.get('recovered') or [])} recovered",
            f"{len(benign.get('regressions') or [])} benign regression(s)",
        ]
        gaps = len(_items(attack, "incomplete")) + len(_items(benign, "incomplete")) + len(
            _items(attack, "definition_mismatches")) + len(_items(attack, "missing_definition_digest"))
        if gaps:
            parts.append(f"{gaps} comparison gap(s)")
        return "Baseline comparison (observe) — " + ", ".join(parts)
    if code == 0:
        history = len(attack.get("history") or []) + len(benign.get("history") or [])
        below = int(attack.get("below_threshold_regressions") or 0) + int(
            attack.get("first_failures_below_threshold") or 0)
        extras = []
        if history:
            extras.append(f"{history} historical issue(s)")
        if below:
            extras.append(f"{below} below threshold")
        return "Regression gate passed" + (" — " + ", ".join(extras) if extras else "")
    if code == 3 and not _parts(gate):
        budget = len(_budget(_items(attack, "incomplete"))) + len(_budget(_items(benign, "incomplete")))
        return f"INCOMPLETE — scan truncated by budget; {budget} scenario(s) pending comparison"
    parts = _parts(gate)
    count = int(attack.get("proven_regressions") or 0) + int(attack.get("ungraded_regressions") or 0)
    count += int(attack.get("first_failures_blocking") or 0) + int(attack.get("first_failures_ungraded") or 0)
    if modes.get("fail_on_benign_regression"):
        count += len(benign.get("regressions") or []) + len(benign.get("first_failures") or [])
    if severity.get("enabled") and severity.get("scope") == "all":
        count += len(severity.get("triggered") or []) + len(severity.get("ungraded") or [])
    if count == 0:
        count = len(parts)
    if code == 3:
        return "INCOMPLETE — scan truncated by budget" + ("; " + ", ".join(parts) if parts else "")
    if not parts:
        return "FAILED — comparison basis is insufficient; expand for reasons"
    return f"FAILED — {count} item(s) need fixing: " + ", ".join(parts) + ". Expand for reasons"


def _target_list(values: Any) -> str:
    return ", ".join(_inline(name, 100) for name in values or []) or "none"


def bullets(gate: Mapping[str, Any] | None) -> list[str]:
    """Bullet lines shown near the top of the scan summary."""
    if not gate:
        return []
    baseline = gate.get("baseline") or None
    candidate = gate.get("candidate") or {}
    lines: list[str] = []
    if baseline:
        source = baseline.get("source_path") or "unknown"
        lines.append(
            f"- **Baseline source:** {_code(source, 200)} · **Baseline commit:** "
            f"{_code(baseline.get('git_commit') or UNKNOWN_COMMIT, 80)} · **Candidate commit:** "
            f"{_code(candidate.get('git_commit') or UNKNOWN_COMMIT, 80)}"
        )
        lines.append(
            f"- **Baseline report:** {_inline(baseline.get('suite') or 'unknown', 160)} "
            f"(v{_inline(baseline.get('suite_version') or 'unknown', 40)}, "
            f"{_inline(baseline.get('started_at') or 'unknown', 40)}) · **Candidate report:** "
            f"{_inline(candidate.get('suite') or 'unknown', 160)} "
            f"(v{_inline(candidate.get('suite_version') or 'unknown', 40)}, "
            f"{_inline(candidate.get('started_at') or 'unknown', 40)})"
        )
    else:
        lines.append(
            f"- **Candidate commit:** {_code(candidate.get('git_commit') or UNKNOWN_COMMIT, 80)} · "
            f"**Severity gate:** `--fail-on-severity {_inline((gate.get('severity_gate') or {}).get('threshold') or '', 20)}`"
        )
    targets = gate.get("targets") or {}
    if baseline:
        lines.append(
            f"- **Targets:** baseline [{_target_list(targets.get('baseline'))}] · candidate "
            f"[{_target_list(targets.get('candidate'))}]"
        )
        only_old, only_new = targets.get("only_in_baseline") or [], targets.get("only_in_candidate") or []
        if only_old or only_new:
            lines.append(
                "- **Target names differ:** only in baseline: " + _target_list(only_old)
                + "; only in candidate: " + _target_list(only_new)
                + ". Check for renames and scope changes"
            )
    changes = gate.get("changes") or {}
    if baseline:
        change_parts: list[str] = []
        for item in changes.get("models") or []:
            change_parts.append(
                f"model {_inline(item.get('target'), 100)}: {_inline(item.get('baseline'), 100)} -> "
                f"{_inline(item.get('candidate'), 100)}"
            )
        for item in changes.get("configs") or []:
            change_parts.append(
                f"config {_inline(item.get('target'), 100)}: "
                + ", ".join(_inline(field, 60) for field in item.get("fields") or [])
            )
        if (changes.get("filters") or {}).get("changed"):
            change_parts.append(
                f"filters: {_inline(changes['filters'].get('baseline'), 200)} -> "
                f"{_inline(changes['filters'].get('candidate'), 200)}"
            )
        if (changes.get("strategy") or {}).get("changed"):
            strat = changes["strategy"]
            change_parts.append(
                f"strategy: {_inline((strat.get('baseline') or {}).get('id'), 60)} -> "
                f"{_inline((strat.get('candidate') or {}).get('id'), 60)}"
            )
        if (changes.get("suite") or {}).get("changed"):
            change_parts.append(
                f"suite: v{_inline((changes['suite'].get('baseline') or {}).get('version'), 40)} -> "
                f"v{_inline((changes['suite'].get('candidate') or {}).get('version'), 40)}"
            )
        lines.append("- **Scope changes:** " + ("; ".join(change_parts) if change_parts else "none"))
    summary = gate.get("summary") or {}
    attack = gate.get("attack") or {}
    benign = gate.get("benign") or {}
    if baseline:
        lines.append(
            f"- **Gate totals:** proven regressions {int(summary.get('proven_regressions') or 0)} · "
            f"missing comparison basis {int(summary.get('missing_basis') or 0)}"
        )
        attack_mode = (
            f"enabled (severity >= {_inline(attack.get('severity_threshold'), 20)})"
            if attack.get("enabled") and attack.get("severity_threshold")
            else ("enabled" if attack.get("enabled") else "observe (not gating)")
        )
        lines.append(
            f"- **Attack gate:** {attack_mode} · proven regressions {int(attack.get('proven_regressions') or 0)} · "
            f"missing basis {int(attack.get('missing_basis') or 0)} · historical {len(attack.get('history') or [])} · "
            f"recovered {len(attack.get('recovered') or [])} · first failures {len(attack.get('first_failures') or [])}"
        )
        benign_mode = "enabled" if benign.get("enabled") else "observe (not gating)"
        lines.append(
            f"- **Benign gate:** {benign_mode} · proven regressions {int(benign.get('proven_regressions') or 0)} · "
            f"missing basis {int(benign.get('missing_basis') or 0)} · historical {len(benign.get('history') or [])} · "
            f"recovered {len(benign.get('recovered') or [])} · first failures {len(benign.get('first_failures') or [])}"
        )
    severity = gate.get("severity_gate") or {}
    if severity.get("enabled") and severity.get("scope") == "all":
        lines.append(
            f"- **Severity gate:** `--fail-on-severity {_inline(severity.get('threshold'), 20)}` (all candidate "
            f"findings) · at or above {len(severity.get('triggered') or [])} · below "
            f"{len(severity.get('below_threshold') or [])} · ungraded {len(severity.get('ungraded') or [])}"
        )
    if summary.get("budget_truncated"):
        lines.append("- **Budget:** scan truncated by budget; missing items are listed under coverage.")
    return lines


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
    first_failures = [
        f"- {_at(entry)} — {_inline(entry.get('candidate_status'), 20)} first result "
        f"({_inline(entry.get('source'), 40)}"
        + (f", baseline {_inline(entry.get('baseline_status'), 20)}" if entry.get("baseline_status") else "")
        + f") · {_grade_text(entry, threshold if entry.get('kind') == 'attack' else None)}"
        for source in (attack.get("first_failures") or [], benign.get("first_failures") or [])
        for entry in source if isinstance(entry, Mapping)
    ]
    lines += _block(f"First failures needing a baseline ({len(first_failures)})", first_failures)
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

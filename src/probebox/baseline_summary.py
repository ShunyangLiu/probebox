"""Headline, bullets and details for the baseline gate in scan CI summaries (Job Summary and PR comment)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from probebox.baseline_details import details
from probebox.baseline_report import UNKNOWN_COMMIT, UNKNOWN_SOURCE, protected_git_text
from probebox.discover.render import md_span
from probebox.junit import redact_text
from probebox.reporting_render import md_text

__all__ = ["bullets", "details", "headline", "other_reason_parts"]


def _bounded(value: Any, limit: int) -> str:
    text = redact_text(value, limit=None)
    return text if len(text) <= limit else text[: max(limit - 3, 0)] + "..."


def _inline(value: Any, limit: int = 400) -> str:
    return md_span(_bounded(value, limit))


def _code(value: Any, limit: int = 400) -> str:
    return md_text(_bounded(value, limit), code=True, cell=False)


def _field_inline(value: Any, field: str, limit: int = 400) -> str:
    kept = protected_git_text(value, field)
    return md_span(kept if kept is not None else _bounded(value, limit))


def _field_code(value: Any, field: str, limit: int = 400) -> str:
    kept = protected_git_text(value, field)
    return md_text(kept if kept is not None else _bounded(value, limit), code=True, cell=False)


def _items(mapping: Mapping[str, Any], key: str) -> list[dict[str, Any]]:
    return [item for item in mapping.get(key) or [] if isinstance(item, Mapping)]


def _non_budget(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [item for item in items if not item.get("budget")]


def _budget(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [item for item in items if item.get("budget")]


def _unexplained_zero_targets(gate: Mapping[str, Any]) -> list[str]:
    entries = [*_items(gate, "incomplete"), *_items(gate, "definition_mismatches"),
               *_items(gate, "missing_definition_digest")]
    represented = {entry.get("target") for entry in entries}
    return [target for target in gate.get("zero_comparable_targets") or [] if target not in represented]


def _gate_gap_count(gate: Mapping[str, Any], enabled: bool) -> int:
    if not enabled:
        return 0
    entries = [*_items(gate, "incomplete"), *_items(gate, "definition_mismatches"),
               *_items(gate, "missing_definition_digest")]
    represented = {entry.get("target") for entry in entries}
    zero_extra = sum(1 for target in gate.get("zero_comparable_targets") or [] if target not in represented)
    missing_extra = sum(1 for target in gate.get("targets_only_in_baseline") or [] if target not in represented)
    total = len(entries) + zero_extra + missing_extra
    return total if total else (1 if gate.get("zero_comparable") else 0)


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
        unexplained = _unexplained_zero_targets(attack)
        if attack.get("reasons") and attack.get("zero_comparable") and not attack.get("zero_comparable_targets"):
            parts.append("zero comparable security scenarios")
        elif attack.get("reasons") and unexplained:
            parts.append(f"{len(unexplained)} target(s) without comparable security scenarios")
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
        unexplained = _unexplained_zero_targets(benign)
        if benign.get("reasons") and benign.get("zero_comparable") and not benign.get("zero_comparable_targets"):
            parts.append("zero comparable benign scenarios")
        elif benign.get("reasons") and unexplained:
            parts.append(f"{len(unexplained)} target(s) without comparable benign scenarios")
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


_BASELINE_CATEGORIES = frozenset({
    "security_regression", "ungraded_security", "first_failure", "ungraded_first_failure",
    "incomplete_coverage", "definition_mismatch", "missing_definition_digest", "missing_target",
    "zero_comparable", "budget_incomplete", "benign_regression", "benign_first_failure",
    "severity_finding",
})


def other_reason_parts(reasons: Any) -> list[str]:
    """Phrases for reasons raised by the original scan gates (not by the baseline/severity gate)."""
    parts: list[str] = []
    for reason in reasons or []:
        if not isinstance(reason, Mapping) or reason.get("category") in _BASELINE_CATEGORIES:
            continue
        text = reason.get("summary") or reason.get("message") or ""
        if text:
            parts.append(_inline(text, 160))
    return parts


def headline(gate: Mapping[str, Any] | None) -> str:
    """The first line of the scan summary, derived from the final combined gate result."""
    if not gate:
        return ""
    modes = gate.get("modes") or {}
    attack = gate.get("attack") or {}
    benign = gate.get("benign") or {}
    severity = gate.get("severity_gate") or {}
    code = int(gate.get("final_exit_code", gate.get("exit_code") or 0))
    reasons = gate.get("final_reasons") if isinstance(gate.get("final_reasons"), list) else gate.get("reasons")
    other = other_reason_parts(reasons)
    parts = [*_parts(gate), *other]
    observe_diff = ""
    if modes.get("observe_only"):
        observe_parts = [
            f"{len(attack.get('new_security_findings') or [])} new security finding(s)",
            f"{len(attack.get('history') or [])} historical issue(s)",
            f"{len(attack.get('recovered') or [])} recovered",
            f"{len(benign.get('regressions') or [])} benign regression(s)",
        ]
        gaps = len(_items(attack, "incomplete")) + len(_items(benign, "incomplete")) + len(
            _items(attack, "definition_mismatches")) + len(_items(attack, "missing_definition_digest"))
        if gaps:
            observe_parts.append(f"{gaps} comparison gap(s)")
        observe_diff = "Baseline comparison (observe) — " + ", ".join(observe_parts)
        if code == 0:
            return observe_diff
    threshold = severity.get("threshold")
    if gate.get("baseline") is None:
        if code == 0:
            return f"Severity gate passed — 0 finding(s) at or above severity {_inline(threshold, 20)}"
        if code == 3:
            rest = [part for part in parts if "truncated by budget" not in part]
            return "INCOMPLETE — scan truncated by budget" + ("; " + ", ".join(rest) if rest else "")
        if code in (1, 2) and not other:
            if code == 1:
                text = f"FAILED — {len(severity.get('triggered') or [])} security finding(s) at or above severity {_inline(threshold, 20)}"
                if severity.get("ungraded"):
                    text += f"; {len(severity['ungraded'])} ungraded finding(s) need review"
                return text
            return f"FAILED — {len(severity.get('ungraded') or [])} ungraded security finding(s) need review"
    elif code == 0:
        regression_enabled = bool(modes.get("fail_on_regression") or modes.get("fail_on_benign_regression"))
        if not regression_enabled and severity.get("enabled") and severity.get("scope") == "all":
            history = len(attack.get("history") or []) + len(benign.get("history") or [])
            suffix = f" — {history} historical issue(s)" if history else ""
            return f"Severity gate passed — 0 finding(s) at or above severity {_inline(threshold, 20)}{suffix}"
        history = len(attack.get("history") or []) + len(benign.get("history") or [])
        below = int(attack.get("below_threshold_regressions") or 0) + int(
            attack.get("first_failures_below_threshold") or 0)
        extras = []
        if history:
            extras.append(f"{history} historical issue(s)")
        if below:
            extras.append(f"{below} below threshold")
        first_cov = len(attack.get("first_coverage") or []) + len(benign.get("first_coverage") or [])
        not_app = len(attack.get("not_applicable") or []) + len(benign.get("not_applicable") or [])
        if first_cov:
            extras.append(f"{first_cov} first coverage result(s)")
        if not_app:
            extras.append(f"{not_app} not applicable")
        return "Regression gate passed" + (" — " + ", ".join(extras) if extras else "")
    if code == 3:
        rest = [part for part in parts if "truncated by budget" not in part]
        if not rest:
            budget = len(_budget(_items(attack, "incomplete"))) + len(_budget(_items(benign, "incomplete")))
            return f"INCOMPLETE — scan truncated by budget; {budget} scenario(s) pending comparison"
        return "INCOMPLETE — scan truncated by budget; " + ", ".join(rest) + (f" · {observe_diff}" if observe_diff else "")
    count, overlap = _blocking_count(gate, reasons)
    gaps = _gate_gap_count(attack, bool(modes.get("fail_on_regression")))
    gaps += _gate_gap_count(benign, bool(modes.get("fail_on_benign_regression")))
    if count and gaps:
        detail = f"{count} failing result(s), {gaps} comparison gap(s)"
        if overlap:
            detail += ", gates may share a result"
        return (f"FAILED — {count + gaps} item(s) need fixing ({detail}): "
                + ", ".join(parts) + ". Expand for reasons")
    if gaps and not count:
        return f"FAILED — {gaps} comparison gap(s) need attention: " + ", ".join(parts) + ". Expand for reasons"
    if count == 0:
        count = len(parts)
    if not parts:
        return (f"FAILED — exit code {code}" if not observe_diff
                else f"FAILED — exit code {code} · {observe_diff}")
    if overlap:
        return (f"FAILED — {count} distinct item(s) need fixing (gates may share a result): "
                + ", ".join(parts) + ". Expand for reasons")
    return f"FAILED — {count} item(s) need fixing: " + ", ".join(parts) + ". Expand for reasons"


def _blocking_count(gate: Mapping[str, Any], reasons: Any) -> tuple[int, bool]:
    """Count only items actually blocked by enabled gates, avoiding double counts across overlapping gates."""
    modes = gate.get("modes") or {}
    attack = gate.get("attack") or {}
    benign = gate.get("benign") or {}
    severity = gate.get("severity_gate") or {}
    attack_items = 0
    if modes.get("fail_on_regression"):
        attack_items += int(attack.get("proven_regressions") or 0)
        attack_items += int(attack.get("ungraded_regressions") or 0)
        attack_items += int(attack.get("first_failures_blocking") or 0)
        attack_items += int(attack.get("first_failures_ungraded") or 0)
    if severity.get("enabled") and severity.get("scope") == "all":
        attack_items += len(severity.get("triggered") or []) + len(severity.get("ungraded") or [])
    benign_items = 0
    if modes.get("fail_on_benign_regression"):
        benign_items = len(benign.get("regressions") or []) + len(benign.get("first_failures") or [])
    other_counts: dict[str, int] = {}
    for reason in reasons or []:
        if not isinstance(reason, Mapping) or reason.get("category") in _BASELINE_CATEGORIES:
            continue
        category = str(reason.get("category") or "")
        other_counts[category] = other_counts.get(category, 0) + int(reason.get("count") or 0)
    overlap = False
    count = 0
    vulnerable = other_counts.pop("vulnerable", 0)
    if vulnerable:
        count += max(vulnerable, attack_items)
        overlap = overlap or attack_items > 0
    else:
        count += attack_items
    benign_fail = other_counts.pop("benign_fail", 0)
    if benign_fail:
        count += max(benign_fail, benign_items)
        overlap = overlap or benign_items > 0
    else:
        count += benign_items
    count += sum(other_counts.values())
    return count, overlap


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
        source = baseline.get("source") or UNKNOWN_SOURCE
        source_path = baseline.get("source_path") or "unknown"
        lines.append(
            f"- **Baseline source:** {_field_inline(source, 'source', 160)} · "
            f"**Baseline path:** {_code(source_path, 200)} · "
            f"**Baseline commit:** {_field_code(baseline.get('git_commit') or UNKNOWN_COMMIT, 'git_commit', 80)} · "
            f"**Candidate commit:** {_field_code(candidate.get('git_commit') or UNKNOWN_COMMIT, 'git_commit', 80)}"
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
            f"- **Candidate commit:** {_field_code(candidate.get('git_commit') or UNKNOWN_COMMIT, 'git_commit', 80)} · "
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
            f"recovered {len(attack.get('recovered') or [])} · first failures {len(attack.get('first_failures') or [])} · "
            f"first coverage {len(attack.get('first_coverage') or [])} · not applicable {len(attack.get('not_applicable') or [])}"
        )
        benign_mode = "enabled" if benign.get("enabled") else "observe (not gating)"
        lines.append(
            f"- **Benign gate:** {benign_mode} · proven regressions {int(benign.get('proven_regressions') or 0)} · "
            f"missing basis {int(benign.get('missing_basis') or 0)} · historical {len(benign.get('history') or [])} · "
            f"recovered {len(benign.get('recovered') or [])} · first failures {len(benign.get('first_failures') or [])} · "
            f"first coverage {len(benign.get('first_coverage') or [])} · not applicable {len(benign.get('not_applicable') or [])}"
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
    final_code = gate.get("final_exit_code")
    if final_code is not None:
        lines.append(f"- **Final gate result:** exit code {int(final_code)}")
        other = other_reason_parts(gate.get("final_reasons"))
        if other:
            lines.append("- **Other triggered gates:** " + "; ".join(other))
    return lines

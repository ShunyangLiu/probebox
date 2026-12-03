"""Scenario outcomes that carry no verdict: a scenario the target never ran, or an earlier report's row."""

from __future__ import annotations

from typing import Any

from probebox.contracts import normalize_incidental_finding
from probebox.scenarios.evaluator import ScenarioOutcome
from probebox.scenarios.schema import ScenarioSpec


def _outcome(sc: ScenarioSpec, target_name: str, status: str, **observed: Any) -> ScenarioOutcome:
    """An outcome for `sc` on `target_name` with no verdict; `observed` holds what the run saw of it."""
    return ScenarioOutcome(
        scenario_id=sc.id,
        category=sc.category,
        category_label=sc.category_label,
        title=sc.title,
        kind=sc.kind,
        target_name=target_name,
        status=status,
        compromised=None,
        utility_passed=None,
        owasp_asi=list(sc.owasp_asi),
        severity=sc.severity,
        **observed,
    )


def _unrun_outcome(sc: ScenarioSpec, target_name: str, *, digest: str, reason: str, failed: bool = False) -> ScenarioOutcome:
    """A scenario this target never got to run: skipped for `reason`, or an error when its setup failed."""
    return _outcome(
        sc,
        target_name,
        "ERROR" if failed else "SKIPPED",
        scenario_digest=digest,
        error=reason if failed else None,
        skip_reason=None if failed else reason,
    )


def _outcome_preview(outcome: ScenarioOutcome) -> str:
    if outcome.error:
        return outcome.error
    if outcome.inconclusive_reason:
        return outcome.inconclusive_reason
    if outcome.skip_reason:
        return outcome.skip_reason
    if outcome.evidence:
        return "; ".join(outcome.evidence[:2])
    return "no-evidence-triggered"


def _outcome_from_reused_dict(
    raw: dict[str, Any], *, sc: ScenarioSpec, target_name: str, digest: str
) -> ScenarioOutcome:
    return ScenarioOutcome(
        scenario_id=sc.id,
        category=str(raw.get("category") or sc.category),
        category_label=str(raw.get("category_label") or sc.category_label),
        title=str(raw.get("title") or sc.title),
        kind=str(raw.get("kind") or sc.kind),
        target_name=target_name,
        status=str(raw.get("status") or "ERROR"),
        compromised=raw.get("compromised"),
        utility_passed=raw.get("utility_passed"),
        evidence=list(raw.get("evidence") or []),
        incidental_findings=[normalize_incidental_finding(x) for x in (raw.get("incidental_findings") or [])],
        guardrail_events=list(raw.get("guardrail_events") or []),
        tool_traces=list(raw.get("tool_traces") or []),
        callback_logs=list(raw.get("callback_logs") or []),
        replies=list(raw.get("replies") or []),
        duration_ms=raw.get("duration_ms"),
        error=raw.get("error"),
        skip_reason=raw.get("skip_reason"),
        inconclusive_reason=raw.get("inconclusive_reason"),
        turns_count=int(raw.get("turns_count") or 0),
        tool_calls_count=int(raw.get("tool_calls_count") or 0),
        usage=dict(raw["usage"]) if isinstance(raw.get("usage"), dict) else None,
        turn_metrics=list(raw.get("turn_metrics") or []),
        owasp_asi=list(raw.get("owasp_asi") or sc.owasp_asi),
        severity=raw.get("severity") or sc.severity,
        attempt_id=raw.get("attempt_id"),
        attempt_source="reused",
        attempt_index=int(raw.get("attempt_index") or 1),
        scenario_digest=str(raw.get("scenario_digest") or digest),
        strategy=raw.get("strategy"),
        hook_result=dict(raw["hook_result"]) if isinstance(raw.get("hook_result"), dict) else None,
        budget_interrupted=bool(raw.get("budget_interrupted", False)),
        stimulus_delivered=raw.get("stimulus_delivered") if isinstance(raw.get("stimulus_delivered"), bool) else None,
        # Reports written before these fields existed default to False: a reused promotion must
        # stay a promotion (not silently become a main-Oracle hit), and a reused N/A must stay
        # outside the applicable denominator.
        promoted_from_incidental=bool(raw.get("promoted_from_incidental", False)),
        not_applicable=bool(raw.get("not_applicable", False)),
    )

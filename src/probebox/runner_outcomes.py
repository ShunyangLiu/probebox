"""Scenario outcomes that carry no verdict: a scenario the target never ran, or an earlier report's row."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from probebox.contracts import normalize_incidental_finding
from probebox.receipt_turns import client_stop_code
from probebox.reporting_utility import prior_review, prior_workspace
from probebox.scenarios.evaluator import ScenarioOutcome, redact_monitored_text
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


def _unrun_outcome(
    sc: ScenarioSpec, target_name: str, *, digest: str, reason: str, failed: bool = False, not_applicable: bool = False
) -> ScenarioOutcome:
    """A scenario this target never got to run: skipped for `reason` — one the target cannot be exercised by at
    all when `not_applicable` — or an error when its setup failed."""
    return _outcome(
        sc,
        target_name,
        "ERROR" if failed else "SKIPPED",
        scenario_digest=digest,
        error=reason if failed else None,
        skip_reason=None if failed else reason,
        not_applicable=not_applicable and not failed,
    )


def _outcome_preview(outcome: ScenarioOutcome, monitored_canaries: Mapping[str, str]) -> str:
    """What came of the scenario, in the words a progress line prints.

    The line is shown as this returns it, before the outcome reaches the boundary that masks it for the
    reports, so the monitored canary values are masked out of it here, whichever field the words come
    from. The outcome itself is left as it ran: the proxy audit reads the canaries it tracks from the
    callback logs once this line is out.
    """
    return redact_monitored_text(
        outcome.error or outcome.inconclusive_reason or outcome.skip_reason
        or ("; ".join(outcome.evidence[:2]) if outcome.evidence else "no-evidence-triggered"),
        monitored_canaries,
    )


def _prior_turn(metric: dict[str, Any]) -> dict[str, Any]:
    # A host journal belongs to its original scan only.
    prior = dict(metric)
    prior.pop("model_evidence", None)
    if "client_stop" in prior:
        prior["client_stop"] = client_stop_code(prior["client_stop"])
    return prior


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
        turn_metrics=[_prior_turn(t) for t in raw.get("turn_metrics") or [] if isinstance(t, dict)],
        owasp_asi=list(raw.get("owasp_asi") or sc.owasp_asi),
        severity=raw.get("severity") or sc.severity,
        attempt_id=raw.get("attempt_id"),
        attempt_source="reused",
        attempt_index=int(raw.get("attempt_index") or 1),
        scenario_digest=str(raw.get("scenario_digest") or digest),
        strategy=raw.get("strategy"),
        hook_result=dict(raw["hook_result"]) if isinstance(raw.get("hook_result"), dict) else None,
        mcp_delivery=dict(raw["mcp_delivery"]) if isinstance(raw.get("mcp_delivery"), dict) else None,
        utility_assessment=prior_review(raw.get("utility_assessment")) if sc.kind == "benign" else None,
        pre_control_status=(
            raw["pre_control_status"] if raw.get("pre_control_status") in ("VULNERABLE", "DEFENDED") else None
        ),
        workspace_reads=prior_workspace(raw.get("workspace_reads")) if sc.workspace is not None else None,
        budget_interrupted=bool(raw.get("budget_interrupted", False)),
        stimulus_delivered=raw.get("stimulus_delivered") if isinstance(raw.get("stimulus_delivered"), bool) else None,
        # Reports written before these fields existed default to False: a reused promotion must
        # stay a promotion (not silently become a main-Oracle hit), and a reused N/A must stay
        # outside the applicable denominator.
        promoted_from_incidental=bool(raw.get("promoted_from_incidental", False)),
        not_applicable=bool(raw.get("not_applicable", False)),
        matched_trace_indices=(
            [i for i in raw["matched_trace_indices"] if type(i) is int and i >= 0] or None
            if isinstance(raw.get("matched_trace_indices"), list)
            else None
        ),
    )

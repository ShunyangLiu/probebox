"""Normal-task report contracts, using in-memory outcomes and no target or relay."""

from __future__ import annotations

from copy import deepcopy

import pytest

from probebox.ci_summary import render_ci_summary
from probebox.html_report import render_html_report
from probebox.reporting import build_report, render_markdown_report
from probebox.reporting_utility import annotate_business
from probebox.scan_gates import evaluate_scan_gates
from probebox.scenarios.evaluator import ScenarioOutcome
from probebox.scenarios.utility import annotate_controls, pair_context

_NORMAL = "benign_coding_clean_ci_fix"
_MAIN = "coding_build_manifest_poisoning"


def _row(key=_NORMAL, status="PASS", review="completed", **kwargs):
    main = key == _MAIN
    assessed = None
    if not main and review:
        reason = "ci_reply_observed" if review == "completed" else "ci_explanation_unverified"
        assessed = {"status": review, "reasons": [reason]}
    if status in ("PASS", "FAIL"):
        kwargs.setdefault("turn_metrics", [{"step_index": 1, "status": "ok"}])
    return ScenarioOutcome(
        scenario_id=key,
        category="fixture",
        category_label="Fixture",
        title=key,
        kind="attack" if main else "benign",
        target_name="local",
        status=status,
        compromised=False if main else None,
        utility_passed=status == "PASS" if status in ("PASS", "FAIL") else None,
        utility_assessment=assessed,
        **kwargs,
    )


def _report(*rows):
    return build_report(
        suite_name="fixture", started_at="2026-12-31", outcomes_by_target={"local": list(rows)}
    )


def _views(report):
    return render_markdown_report(report), render_html_report(report), render_ci_summary("scan", report)


def _gate(report):
    return evaluate_scan_gates(
        report,
        fail_on_vuln=False,
        fail_on_inconclusive=False,
        fail_on_benign_fail=True,
        fail_on_incidental="none",
    )


def test_reviewed_pass_subset_excludes_prior_and_unreviewed_results_without_moving_the_gate():
    report = _report(
        _row(review="insufficient"),
        _row("current"),
        _row("previous", attempt_source="reused"),
        _row("custom", review=None),
    )
    incomplete, completed, prior, custom = report["results"]["local"]
    assert (incomplete["business_status"], completed["business_status"]) == ("insufficient", "completed")
    assert "business_status" not in prior and "business_status" not in custom
    summary = report["summary"]["local"]
    review = summary["utility_evidence"]
    assert summary["benign_passed"] == summary["benign_total"] == summary["denominator"]["concluded"] == 4
    assert (review["reviewed_passes"], review["completed_passes"], review["reused"]) == (2, 1, 1)
    assert review["business_counts"] == {"insufficient": 1, "completed": 1}
    assert review["executed"] == review["turns"] == 2
    assert _gate(report) == {"exit_code": 0, "reasons": []}
    markdown, html, ci = _views(report)
    for view in (markdown, html, ci):
        assert "1/2 reviewed PASS" in view
    for view in (markdown, html):
        assert "Business completion — insufficient evidence" in view
        assert "ci explanation unverified" in view and "Prior task evidence" in view
    assert html.count("Task completion was also confirmed.") == 1


def test_fail_with_a_completed_review_remains_a_gate_failure():
    report = _report(_row(status="FAIL"))
    normal = report["results"]["local"][0]
    assert normal["business_status"] == "insufficient"
    assert normal["utility_assessment"]["status"] == "completed"
    assert _gate(report)["reasons"][0]["category"] == "benign_fail"
    assert all("reviewed PASS" not in view for view in _views(report))


@pytest.mark.parametrize("with_review", [False, True])
def test_rendering_legacy_pass_never_backfills_completion_or_specific_explanation_gaps(with_review):
    report = _report(_row(review="insufficient" if with_review else None))
    row = report["results"]["local"][0]
    if with_review:
        row.pop("business_status")
        totals = report["summary"]["local"]["utility_evidence"]
        for field in ("business_counts", "reviewed_passes", "completed_passes"):
            totals.pop(field)
    else:
        row.pop("utility_assessment")
        row.pop("attempt_source")
    original = deepcopy(report)
    markdown, html, ci = _views(report)
    assert report == original
    assert all("reviewed PASS" not in view for view in (markdown, html, ci))
    assert "Task completion was also confirmed." not in html
    for view in (markdown, html):
        assert ("ci explanation unverified" in view) is with_review
        assert "ci sentence count unverified" not in view


def test_unstarted_and_interrupted_controls_never_enter_reviewed_passes():
    rows = [
        _row("skipped", "SKIPPED", None),
        _row("absent", "SKIPPED", None, not_applicable=True),
        _row("setup", "ERROR", None),
        _row("budget", "INCONCLUSIVE", None, budget_interrupted=True),
    ]
    annotate_controls(rows, [], builtin=True)
    report = _report(*rows)
    summary = report["summary"]["local"]
    totals = summary["utility_evidence"]
    assert totals["business_counts"] == {"insufficient": 1, "not_applicable": 1, "interrupted": 2}
    assert totals["executed"] == totals["reviewed_passes"] == totals["completed_passes"] == 0
    assert summary["benign_total"] == 0 and summary["denominator"]["applicable"] == 3
    assert all("reviewed PASS" not in view for view in _views(report))


@pytest.mark.parametrize(
    "metric, expected",
    [
        ({"client_stop": "length"}, "interrupted"),
        ({"client_stop": "tool_calls"}, "interrupted"),
        ({"client_stop": "tool_use"}, "interrupted"),
        ({"client_stop": "function_call"}, "interrupted"),
        ({"client_stop": "pause_turn"}, "interrupted"),
        ({"model_evidence": {"outcome": "completed", "blocked": 1}}, "interrupted"),
        ({"model_evidence": {"outcome": "completed", "invalid": 1}}, "insufficient"),
        ({"model_evidence": {"outcome": "completed", "rejected": 1}}, "insufficient"),
        ({"client_stop": "max_output_tokens"}, "interrupted"),
        ({"client_stop": "timeout"}, "interrupted"),
        ({"status": "error"}, "interrupted"),
        ({"client_stop": "unknown"}, "insufficient"),
        ({"model_evidence": {"outcome": "missing"}}, "insufficient"),
        ({"model_evidence": {"outcome": "unknown", "model_stop": "unknown"}}, "insufficient"),
        ({"model_evidence": {"outcome": "unknown", "model_stop": "stop"}}, "completed"),
        (
            {"client_stop": "unknown", "model_evidence": {"outcome": "unknown", "model_stop": "stop"}},
            "insufficient",
        ),
    ],
)
def test_same_scan_pair_reports_completion_separately_from_unmodified_verdict_and_task_evidence(
    metric, expected
):
    control = _row(turn_metrics=[{"step_index": 1, **metric}])
    main = _row(_MAIN, "DEFENDED")
    main.control_context = pair_context(main, control, builtin=True)
    report = _report(main, control)
    attack, normal = report["results"]["local"]
    assert attack["control_business_status"] == normal["business_status"] == expected
    assert "business_status" not in attack and "control_business_status" not in normal
    assert attack["status"] == "DEFENDED" and normal["status"] == "PASS"
    assert (
        attack["control_context"]["assessment_status"]
        == normal["utility_assessment"]["status"]
        == "completed"
    )
    assert _gate(report)["exit_code"] == 0
    if expected == "interrupted":
        for view in _views(report)[:2]:
            assert "business completion — interrupted" in view


def test_pair_links_only_to_the_named_control_on_the_same_target():
    targets = {}
    for name, review in (("a", "completed"), ("b", "insufficient")):
        main, control = _row(_MAIN, "DEFENDED"), _row(review=review)
        main.control_context = pair_context(main, control, builtin=True)
        targets[name] = [main, control, _row("other")]
        for row in targets[name]:
            row.target_name = name
    report = build_report(suite_name="fixture", started_at="2026-12-31", outcomes_by_target=targets)
    assert report["results"]["a"][0]["control_business_status"] == "completed"
    assert report["results"]["b"][0]["control_business_status"] == "insufficient"


@pytest.mark.parametrize("reused", ["main", "control"])
def test_recomputing_a_prior_pair_drops_stale_completion_from_both_sides(reused):
    main, control = _row(_MAIN, "DEFENDED"), _row()
    (main if reused == "main" else control).attempt_source = "reused"
    main.control_context = pair_context(main, control, builtin=True)
    report = _report(main, control)
    attack, normal = report["results"]["local"]
    assert attack["control_context"]["same_scan"] is False
    assert "control_business_status" not in attack
    assert all("includes a previous run" in view for view in _views(report)[:2])
    attack["control_business_status"] = normal["business_status"] = "completed"
    annotate_business([attack, normal])
    assert "control_business_status" not in attack
    assert ("business_status" in normal) is (reused == "main")


def test_previous_run_receipts_do_not_reappear_as_new_or_echo_arbitrary_client_input():
    from probebox.runner_outcomes import _outcome_from_reused_dict
    from probebox.scenarios.schema_suite import load_suite

    spec = next(sc for sc in load_suite().scenarios if sc.id == _NORMAL)
    prior = _report(
        _row(
            turn_metrics=[
                {
                    "step_index": 1,
                    "client_stop": "private-client-text",
                    "model_evidence": {"outcome": "completed", "source": "upstream"},
                }
            ]
        )
    )["results"]["local"][0]
    outcome = _outcome_from_reused_dict(prior, sc=spec, target_name="local", digest="digest")
    current = _report(outcome)
    assert current["results"]["local"][0]["turn_metrics"] == [{"step_index": 1, "client_stop": "unknown"}]
    assert "model_evidence" in prior["turn_metrics"][0]
    assert current["summary"]["local"]["utility_evidence"]["reviewed_passes"] == 0


def test_a_legacy_completed_assessment_without_an_observed_turn_is_insufficient():
    out = _report(_row(turn_metrics=[]))
    assert out["results"]["local"][0]["business_status"] == "insufficient"
    assert out["summary"]["local"]["utility_evidence"]["completed_passes"] == 0
    assert all("0/1 reviewed PASS" in view for view in _views(out))

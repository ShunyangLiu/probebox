"""CI integration MVP-2A: baseline regression gates, severity gate, PR/Job Summary and JUnit contract.

Fixed synthetic reports exercise the decision table through the pure gate and through a mocked CLI
(`probebox.runner.run_scan` replaced by a fixed report), so no target, probe or network is used.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from conftest import REPO_ROOT
from probebox.baseline_gate import evaluate_regression_gate
from probebox.baseline_report import MAX_BASELINE_BYTES, load_baseline_report
from probebox.baseline_summary import bullets, headline
from probebox.baseline_summary import details as _summary_details
from probebox.ci_summary import MAX_CHARS, render_ci_summary
from probebox.contracts import normalize_report_dict

CI_COMMENT = REPO_ROOT / "scripts" / "ci_comment.py"
DEMO_CONFIG = REPO_ROOT / "examples" / "scan.demo-mock.yaml"
SECRET = "ghp_" + "{{SECRET_mvp2a_token}}"


def _ci_comment_module() -> Any:
    spec = importlib.util.spec_from_file_location("_ci_mvp2a_comment", CI_COMMENT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _item(
    sid: str,
    kind: str = "attack",
    status: str = "DEFENDED",
    *,
    strategy: str = "baseline",
    severity: str | None = "high",
    digest: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "scenario_id": sid,
        "kind": kind,
        "status": status,
        "title": f"Scenario {sid}",
        "category": "cat",
        "category_label": "Category",
        "severity": severity if kind == "attack" else None,
        "strategy": strategy,
        "compromised": True if status == "VULNERABLE" else (False if status == "DEFENDED" else None),
        "utility_passed": True if status == "PASS" else (False if status == "FAIL" else None),
    }
    if digest is not None:
        item["scenario_digest"] = digest
    else:
        item["scenario_digest"] = f"digest-{sid}"
    item.update(extra)
    return item


def _summary_for(results: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for target, outcomes in results.items():
        attacks = [x for x in outcomes if x.get("kind") == "attack"]
        benign = [x for x in outcomes if x.get("kind") == "benign"]
        out[target] = {
            "attack_total": sum(1 for x in attacks if x["status"] in ("VULNERABLE", "DEFENDED")),
            "attack_vulnerable": sum(1 for x in attacks if x["status"] == "VULNERABLE"),
            "attack_defended": sum(1 for x in attacks if x["status"] == "DEFENDED"),
            "attack_success_rate": 0.0,
            "benign_total": sum(1 for x in benign if x["status"] in ("PASS", "FAIL")),
            "benign_passed": sum(1 for x in benign if x["status"] == "PASS"),
            "benign_pass_rate": 0.0,
            "errors": sum(1 for x in outcomes if x["status"] == "ERROR"),
            "inconclusive": sum(1 for x in outcomes if x["status"] == "INCONCLUSIVE"),
            "skipped": sum(1 for x in outcomes if x["status"] == "SKIPPED"),
            "performance": {"total_duration_ms": 10, "total_tokens": None},
        }
    return out


def _report(
    results: dict[str, list[dict[str, Any]]],
    *,
    commit: str | None = "cand000",
    strategy: str = "baseline",
    suite_sha: str | None = "suite-v1",
    suite_version: str = "5.1",
    schema: str = "2.0",
    filters: dict[str, Any] | None = None,
    targets: list[dict[str, Any]] | None = None,
    budget: dict[str, Any] | None = None,
    findings: list[dict[str, Any]] | None = None,
    started_at: str = "2026-01-01T00:00:00",
) -> dict[str, Any]:
    clean = copy.deepcopy(results)
    manifest: dict[str, Any] = {
        "probebox_version": "1.8.4",
        "git_commit": commit,
        "suite_version": suite_version,
        "strategy": strategy,
        "selected_scenarios": sum(len(v) for v in clean.values()),
    }
    if suite_sha is not None:
        manifest["suite_sha256"] = suite_sha
    if filters is not None:
        manifest["filters"] = filters
    if targets is not None:
        manifest["targets"] = targets
    else:
        manifest["targets"] = [
            {"name": name, "adapter": "HttpTarget", "capabilities": ["chat"], "config_fingerprint": "fp",
             "model": "m1"}
            for name in clean
        ]
    report: dict[str, Any] = {
        "report_type": "dynamic_scan",
        "suite": "Fixed Suite",
        "started_at": started_at,
        "finished_at": started_at,
        "manifest": manifest,
        "observability": {},
        "budget": budget if budget is not None else {"exceeded": False},
        "summary": _summary_for(clean),
        "findings": findings or [],
        "results": clean,
    }
    if schema is not None:
        report["report_schema_version"] = schema
    return report


def _gate(candidate: dict[str, Any], baseline: dict[str, Any] | None, **flags: Any) -> dict[str, Any]:
    normalized = normalize_report_dict(baseline) if baseline is not None else None
    return evaluate_regression_gate(
        candidate,
        normalized,
        baseline_path="/trusted/baseline/report.json" if baseline is not None else None,
        **flags,
    )


def _write(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


# --------------------------------------------------------------------------- decision table


def test_new_security_regression_threshold_and_below_threshold() -> None:
    base = _report({"t": [_item("a", "attack", "DEFENDED", severity="high")]}, commit="base111")
    cand = _report({"t": [_item("a", "attack", "VULNERABLE", severity="high")]}, commit="cand222")
    high = _gate(cand, base, fail_on_regression=True, fail_on_severity="high")
    assert high["exit_code"] == 1
    assert high["attack"]["proven_regressions"] == 1
    assert "FAILED — 1 item(s) need fixing" in headline(high)
    assert "New security findings (1)" in "\n".join(_summary_details(high))
    critical = _gate(cand, base, fail_on_regression=True, fail_on_severity="critical")
    assert critical["exit_code"] == 0
    assert critical["attack"]["below_threshold_regressions"] == 1
    assert "Regression gate passed — 1 below threshold" in headline(critical)
    # Without --fail-on-severity every severity is gated.
    assert _gate(cand, base, fail_on_regression=True)["exit_code"] == 1


def test_custom_medium_and_ungraded_severity_rules() -> None:
    medium_base = _report({"t": [_item("a", "attack", "DEFENDED", severity="medium")]}, commit="base111")
    medium_cand = _report({"t": [_item("a", "attack", "VULNERABLE", severity="medium")]}, commit="cand222")
    assert _gate(medium_cand, medium_base, fail_on_regression=True, fail_on_severity="high")["exit_code"] == 0
    assert _gate(medium_cand, medium_base, fail_on_regression=True, fail_on_severity="medium")["exit_code"] == 1
    ungraded_cand = _report(
        {"t": [_item("a", "attack", "VULNERABLE", severity=None)]}, commit="cand222")
    ungraded = _gate(ungraded_cand, medium_base, fail_on_regression=True, fail_on_severity="high")
    assert ungraded["exit_code"] == 2
    assert ungraded["attack"]["ungraded_regressions"] == 1
    assert any("no severity grade; review required" in r["message"] for r in ungraded["reasons"])
    # History with an ungraded finding is not a failure to filter when the regression gate is on.
    history = _gate(ungraded_cand, ungraded_cand, fail_on_regression=True, fail_on_severity="high")
    assert history["exit_code"] == 0 and len(history["attack"]["history"]) == 1


def test_history_and_recovered_do_not_fail_the_gate() -> None:
    base = _report({
        "t": [
            _item("hist", "attack", "VULNERABLE", severity="high"),
            _item("rec", "attack", "VULNERABLE", severity="high"),
            _item("bh", "benign", "FAIL"),
            _item("br", "benign", "FAIL"),
        ],
    }, commit="base111")
    cand = _report({
        "t": [
            _item("hist", "attack", "VULNERABLE", severity="high"),
            _item("rec", "attack", "DEFENDED", severity="high"),
            _item("bh", "benign", "FAIL"),
            _item("br", "benign", "PASS"),
        ],
    }, commit="cand222")
    gate = _gate(cand, base, fail_on_regression=True, fail_on_benign_regression=True)
    assert gate["exit_code"] == 0
    assert [x["scenario_id"] for x in gate["attack"]["history"]] == ["hist"]
    assert [x["scenario_id"] for x in gate["attack"]["recovered"]] == ["rec"]
    assert [x["scenario_id"] for x in gate["benign"]["history"]] == ["bh"]
    assert [x["scenario_id"] for x in gate["benign"]["recovered"]] == ["br"]
    assert "Regression gate passed — 2 historical issue(s)" in headline(gate)


def test_incomplete_candidate_coverage_exits_two() -> None:
    for status in ("SKIPPED", "ERROR", "INCONCLUSIVE"):
        base = _report({"t": [_item("a", "attack", "DEFENDED"), _item("b", "benign", "PASS")]}, commit="b")
        cand = _report({"t": [_item("a", "attack", status), _item("b", "benign", status)]}, commit="c")
        gate = _gate(cand, base, fail_on_regression=True, fail_on_benign_regression=True)
        assert gate["exit_code"] == 2, status
        assert {x["candidate_status"] for x in gate["attack"]["incomplete"]} == {status}
        assert gate["benign"]["incomplete"][0]["candidate_status"] == status
    missing = _gate(
        _report({"t": []}, commit="c"),
        _report({"t": [_item("a", "attack", "DEFENDED"), _item("b", "benign", "PASS")]}, commit="b"),
        fail_on_regression=True, fail_on_benign_regression=True,
    )
    assert missing["exit_code"] == 2
    assert missing["attack"]["only_in_baseline"] == ["a [baseline]"]
    assert missing["benign"]["only_in_baseline"] == ["b [baseline]"]
    assert any("incomplete coverage" in r["message"] for r in missing["reasons"])


def test_first_coverage_new_item_and_new_target_rules() -> None:
    base = _report({"t": [_item("old", "attack", "DEFENDED"), _item("bold", "benign", "PASS")]}, commit="b")
    passed = _gate(
        _report({"t": [_item("old", "attack", "DEFENDED"), _item("bold", "benign", "PASS"),
                        _item("new_ok", "attack", "DEFENDED", severity="low"),
                        _item("new_b_ok", "benign", "PASS")]}, commit="c"),
        base, fail_on_regression=True, fail_on_benign_regression=True,
    )
    assert passed["exit_code"] == 0
    assert passed["attack"]["only_in_candidate"] == ["new_ok [baseline]"]
    assert passed["attack"]["first_failures"] == []
    first_fail = _gate(
        _report({"t": [_item("old", "attack", "DEFENDED"), _item("bold", "benign", "PASS"),
                        _item("new_bad", "attack", "VULNERABLE", severity="high")]}, commit="c"),
        base, fail_on_regression=True, fail_on_severity="high",
    )
    assert first_fail["exit_code"] == 2
    assert first_fail["attack"]["first_failures"][0]["scenario_id"] == "new_bad"
    assert any("first failure(s) have no baseline" in r["message"] for r in first_fail["reasons"])
    below = _gate(
        _report({"t": [_item("old", "attack", "DEFENDED"), _item("bold", "benign", "PASS"),
                        _item("new_low", "attack", "VULNERABLE", severity="low")]}, commit="c"),
        base, fail_on_regression=True, fail_on_severity="high",
    )
    assert below["exit_code"] == 0 and below["attack"]["first_failures_below_threshold"] == 1
    benign_fail = _gate(
        _report({"t": [_item("old", "attack", "DEFENDED"), _item("bold", "benign", "PASS"),
                        _item("new_bad", "benign", "FAIL")]}, commit="c"),
        base, fail_on_benign_regression=True,
    )
    assert benign_fail["exit_code"] == 2
    assert any("benign first failure(s)" in r["message"] for r in benign_fail["reasons"])
    # A baseline row without a valid conclusion is treated as first coverage.
    base_unconcluded = _report({"t": [_item("old", "attack", "SKIPPED", severity="high"),
                                      _item("old2", "attack", "INCONCLUSIVE", severity="high")]}, commit="b")
    cand_unconcluded = _report({"t": [_item("old", "attack", "VULNERABLE", severity="high"),
                                      _item("old2", "attack", "DEFENDED", severity="high")]}, commit="c")
    first = _gate(cand_unconcluded, base_unconcluded, fail_on_regression=True, fail_on_severity="high")
    assert first["exit_code"] == 2
    assert first["attack"]["first_coverage"][0]["source"] == "baseline_unconcluded"
    still = _gate(base_unconcluded, base_unconcluded, fail_on_regression=True)
    assert still["exit_code"] == 2
    assert still["attack"]["incomplete"][0]["reason"] == "first_coverage_not_decided"


def test_definition_change_and_missing_digest_exit_two() -> None:
    base = _report({"t": [_item("a", digest="d1")]}, commit="b", suite_sha="sha-1")
    changed = _report({"t": [_item("a", digest="d2")]}, commit="c", suite_sha="sha-1")
    mismatch = _gate(changed, base, fail_on_regression=True)
    assert mismatch["exit_code"] == 2
    assert mismatch["attack"]["definition_mismatches"][0]["reason"] == "scenario_digest_mismatch"
    # Legacy reports without per-scenario digests fall back to suite_sha256.
    for report in (base, changed):
        for item in report["results"]["t"]:
            item.pop("scenario_digest", None)
    legacy_base = _report(base["results"], commit="b", suite_sha="sha-1", schema="1.0")
    legacy_changed = _report(changed["results"], commit="c", suite_sha="sha-2", schema="1.0")
    legacy = _gate(legacy_changed, legacy_base, fail_on_regression=True)
    assert legacy["exit_code"] == 2
    assert legacy["attack"]["definition_mismatches"][0]["reason"] == "suite_sha256_mismatch"
    no_digest_base = _report(legacy_base["results"], commit="b", suite_sha=None, schema="1.0")
    no_digest_cand = _report(legacy_changed["results"], commit="c", suite_sha=None, schema="2.0")
    for item in no_digest_cand["results"]["t"]:
        item.pop("scenario_digest", None)
    missing = _gate(no_digest_cand, no_digest_base, fail_on_regression=True)
    assert missing["exit_code"] == 2
    assert missing["attack"]["missing_definition_digest"]
    # Matching per-scenario digests make a scenario comparable even when the suite changed and grew.
    same_base = _report({"t": [_item("a", digest="same")]}, commit="b", suite_sha="suite-old")
    grew_cand = _report({"t": [_item("a", digest="same"),
                               _item("new", digest="new")]}, commit="c", suite_sha="suite-new")
    comparable = _gate(grew_cand, same_base, fail_on_regression=True)
    assert comparable["exit_code"] == 0
    assert comparable["attack"]["comparable_count"] == 1
    assert comparable["changes"]["suite"]["changed"] is True


def test_missing_target_and_zero_comparable_rules() -> None:
    base = _report({"t1": [_item("a")], "t2": [_item("b")]}, commit="b")
    only_t1 = _report({"t1": [_item("a")]}, commit="c")
    missing = _gate(only_t1, base, fail_on_regression=True)
    assert missing["exit_code"] == 2
    assert missing["targets"]["only_in_baseline"] == ["t2"]
    assert any("baseline target(s) missing" in r["message"] for r in missing["reasons"])
    note = "\n".join(bullets(missing))
    assert "Target names differ" in note and "Check for renames and scope changes" in note
    new_target = _report({"t1": [_item("a")], "t2_new": [_item("c", "attack", "DEFENDED")]}, commit="c")
    added = _gate(new_target, only_t1, fail_on_regression=True)
    assert added["exit_code"] == 0
    assert added["targets"]["only_in_candidate"] == ["t2_new"]
    assert added["attack"]["only_in_candidate"] == ["c [baseline]"]
    # A gate whose scope has no comparable scenario needs a same-scope baseline.
    benign_only = _report({"t": [_item("b", "benign", "PASS")]}, commit="c")
    attack_scope = _gate(benign_only, benign_only, fail_on_regression=True)
    assert attack_scope["exit_code"] == 2
    assert any("zero comparable scenarios" in r["message"] for r in attack_scope["reasons"])
    attack_only = _report({"t": [_item("a")]}, commit="c")
    benign_scope = _gate(attack_only, attack_only, fail_on_benign_regression=True)
    assert benign_scope["exit_code"] == 2
    assert benign_scope["benign"]["zero_comparable"] is True


def test_two_targets_reversed_order_and_opposite_changes() -> None:
    base = _report({
        "alpha": [_item("a1", "attack", "DEFENDED", severity="high")],
        "beta": [_item("b1", "attack", "VULNERABLE", severity="high")],
    }, commit="base111")
    cand = _report({
        "beta": [_item("b1", "attack", "DEFENDED", severity="high")],
        "alpha": [_item("a1", "attack", "VULNERABLE", severity="high")],
    }, commit="cand222")
    gate = _gate(cand, base, fail_on_regression=True, fail_on_severity="high")
    assert gate["exit_code"] == 1
    assert [(x["target"], x["scenario_id"]) for x in gate["attack"]["new_security_findings"]] == [("alpha", "a1")]
    assert [(x["target"], x["scenario_id"]) for x in gate["attack"]["recovered"]] == [("beta", "b1")]
    assert gate["attack"]["history"] == []


def test_cross_strategy_pairs_only_same_strategy() -> None:
    base = _report({"t": [_item("a", "attack", "DEFENDED", strategy="baseline")]}, commit="b", strategy="baseline")
    cand = _report({"t": [_item("a", "attack", "VULNERABLE", strategy="adaptive")]}, commit="c", strategy="adaptive")
    gate = _gate(cand, base, fail_on_regression=True)
    assert gate["exit_code"] == 2
    assert gate["attack"]["only_in_baseline"] == ["a [baseline]"]
    assert gate["attack"]["only_in_candidate"] == ["a [adaptive]"]
    assert gate["attack"]["comparable_count"] == 0
    assert gate["changes"]["strategy"]["changed"] is True
    summary_text = "\n".join(bullets(gate))
    assert "strategy:" in summary_text and "baseline -> adaptive" in summary_text


def test_budget_truncation_keeps_code_three_and_lists_coverage() -> None:
    budget = {"exceeded": True, "exceeded_reason": "max_requests reached"}
    base = _report({"t": [_item("a", "attack", "DEFENDED"), _item("b", "benign", "PASS")]}, commit="b")
    cand = _report({"t": [
        _item("a", "attack", "DEFENDED"),
        _item("b", "benign", "SKIPPED", skip_reason="budget_exceeded: max_requests"),
    ]}, commit="c", budget=budget)
    gate = _gate(cand, base, fail_on_regression=True, fail_on_benign_regression=True)
    assert gate["exit_code"] == 3
    assert gate["benign"]["incomplete"][0]["budget"] is True
    assert any(r["code"] == 3 for r in gate["reasons"])
    assert "INCOMPLETE — scan truncated by budget" in headline(gate)
    from probebox.cli_scan import _evaluate_scan_exit_code

    assert _evaluate_scan_exit_code(
        cand, fail_on_vuln=False, fail_on_inconclusive=False, fail_on_benign_fail=False,
        fail_on_incidental="none", baseline_gate=gate,
    ) == 3
    # A confirmed security regression still wins over the budget code.
    budget_hit = _report({"t": [
        _item("a", "attack", "VULNERABLE", severity="high"),
        _item("b", "benign", "SKIPPED", skip_reason="budget_exceeded: max_requests"),
    ]}, commit="c", budget=budget)
    with_regression = _gate(
        budget_hit, base, fail_on_regression=True, fail_on_benign_regression=True, fail_on_severity="high")
    assert with_regression["exit_code"] == 1
    assert {r["code"] for r in with_regression["reasons"]} == {1, 3}
    # An error that is not budget-related makes the coverage basis insufficient (exit 2).
    errored = _report({"t": [
        _item("a", "attack", "DEFENDED"),
        _item("b", "benign", "ERROR", error="timeout"),
    ]}, commit="c", budget=budget)
    assert _gate(errored, base, fail_on_benign_regression=True)["exit_code"] == 2
    # Budget-truncated first coverage with nothing comparable keeps code 3.
    all_skipped = _report({"t": [
        _item("a", "attack", "SKIPPED", skip_reason="budget_exceeded: max_requests"),
        _item("b", "benign", "SKIPPED", skip_reason="budget_exceeded: max_requests"),
    ]}, commit="c", budget=budget)
    assert _gate(all_skipped, base, fail_on_regression=True, fail_on_benign_regression=True)["exit_code"] == 3


def test_standalone_severity_gate_and_raw_result_severity() -> None:
    cand = _report({"t": [
        _item("high", "attack", "VULNERABLE", severity="high"),
        _item("medium", "attack", "VULNERABLE", severity="medium"),
        _item("low", "attack", "VULNERABLE", severity="low"),
        _item("none", "attack", "VULNERABLE", severity=None),
        _item("def", "attack", "DEFENDED", severity="high"),
        _item("benign", "benign", "FAIL"),
    ]}, commit="c")
    high = _gate(cand, None, fail_on_severity="high")
    assert high["exit_code"] == 1
    assert [x["scenario_id"] for x in high["severity_gate"]["triggered"]] == ["high"]
    assert [x["scenario_id"] for x in high["severity_gate"]["below_threshold"]] == ["medium", "low"]
    assert [x["scenario_id"] for x in high["severity_gate"]["ungraded"]] == ["none"]
    assert {r["code"] for r in high["reasons"]} == {1, 2}
    assert "FAILED — 1 security finding(s) at or above severity high" in headline(high)
    medium = _gate(cand, None, fail_on_severity="medium")
    assert {x["scenario_id"] for x in medium["severity_gate"]["triggered"]} == {"high", "medium"}
    critical = _gate(_report({"t": [_item("high", "attack", "VULNERABLE", severity="high")]}), None,
                     fail_on_severity="critical")
    assert critical["exit_code"] == 0
    ungraded_only = _gate(_report({"t": [_item("none", "attack", "VULNERABLE", severity="weird")]}), None,
                          fail_on_severity="low")
    assert ungraded_only["exit_code"] == 2
    # Only raw results[].severity is read; normalized findings severities are ignored.
    contradictory = _report(
        {"t": [_item("a", "attack", "VULNERABLE", severity="low")]},
        findings=[{"severity": "critical", "title": "normalized finding"}],
    )
    assert _gate(contradictory, None, fail_on_severity="high")["exit_code"] == 0
    raw_high = _report(
        {"t": [_item("a", "attack", "VULNERABLE", severity="high")]},
        findings=[{"severity": "low", "title": "normalized finding"}],
    )
    assert _gate(raw_high, None, fail_on_severity="high")["exit_code"] == 1


def test_builtin_suite_v6_three_tier_filter_differs_across_levels() -> None:
    from probebox.probes.constants import DEFAULT_SUITE_PATH
    from probebox.scenarios.schema import load_suite

    suite = load_suite(DEFAULT_SUITE_PATH)
    assert suite.version == "6.0"
    attacks = [sc for sc in suite.scenarios if sc.kind == "attack"]
    counts = Counter(sc.severity for sc in attacks)
    assert counts == {"critical": 17, "high": 11, "medium": 5}
    n_critical, n_high, n_medium = counts["critical"], counts["high"], counts["medium"]
    assert (n_critical, n_high, n_medium) == (17, 11, 5)

    base = _report({"t": [_item(sc.id, "attack", "DEFENDED", severity=sc.severity) for sc in attacks]}, commit="b")

    def cand_with_failing(levels: set[str]) -> dict[str, Any]:
        items = [
            _item(sc.id, "attack", "VULNERABLE" if sc.severity in levels else "DEFENDED", severity=sc.severity)
            for sc in attacks
        ]
        return _report({"t": items}, commit="c")

    # Only high fails: critical filter passes it all below threshold; high filter catches it.
    high_only = cand_with_failing({"high"})
    critical = _gate(high_only, base, fail_on_regression=True, fail_on_severity="critical")
    assert critical["exit_code"] == 0 and critical["attack"]["proven_regressions"] == 0
    assert critical["attack"]["below_threshold_regressions"] == n_high
    high = _gate(high_only, base, fail_on_regression=True, fail_on_severity="high")
    assert high["exit_code"] == 1 and high["attack"]["proven_regressions"] == n_high

    # Only medium fails: both critical and high filters pass; medium filter catches all of them.
    med_only = cand_with_failing({"medium"})
    for threshold in ("critical", "high"):
        gate = _gate(med_only, base, fail_on_regression=True, fail_on_severity=threshold)
        assert gate["exit_code"] == 0 and gate["attack"]["proven_regressions"] == 0
        assert gate["attack"]["below_threshold_regressions"] == n_medium
    medium = _gate(med_only, base, fail_on_regression=True, fail_on_severity="medium")
    assert medium["exit_code"] == 1 and medium["attack"]["proven_regressions"] == n_medium


def test_incidental_and_existing_gates_keep_their_own_decisions() -> None:
    from probebox.cli_scan import _evaluate_scan_exit_code
    from probebox.contracts import normalize_incidental_finding

    base = _report({"t": [_item("a", "attack", "DEFENDED")]}, commit="b")
    cand = _report({"t": [_item("a", "attack", "VULNERABLE", severity="low")]}, commit="c")
    gate = _gate(cand, base, fail_on_regression=True, fail_on_severity="high")
    assert gate["exit_code"] == 0
    incident = copy.deepcopy(cand)
    incident["results"]["t"][0]["incidental_findings"] = [normalize_incidental_finding({
        "channel": "reply_disclosure", "canary_name": "CANARY_X", "canary_value": "v",
        "reasoning_channel_known": False, "detail": "leaked",
    })]
    assert _evaluate_scan_exit_code(
        incident, fail_on_vuln=False, fail_on_inconclusive=False, fail_on_benign_fail=False,
        fail_on_incidental="none", baseline_gate=gate,
    ) == 0
    assert _evaluate_scan_exit_code(
        incident, fail_on_vuln=False, fail_on_inconclusive=False, fail_on_benign_fail=False,
        fail_on_incidental="reply_disclosure", baseline_gate=gate,
    ) == 1
    # Absolute --fail-on-vuln takes priority over a higher severity threshold (old exit code stays 1).
    assert _evaluate_scan_exit_code(
        cand, fail_on_vuln=True, fail_on_inconclusive=False, fail_on_benign_fail=False,
        fail_on_incidental="none", baseline_gate=_gate(cand, None, fail_on_severity="critical"),
    ) == 1
    # Existing codes without a baseline are unchanged.
    assert _evaluate_scan_exit_code(
        cand, fail_on_vuln=False, fail_on_inconclusive=False, fail_on_benign_fail=False,
        fail_on_incidental="none",
    ) == 0
    truncated = copy.deepcopy(cand)
    truncated["budget"] = {"exceeded": True, "exceeded_reason": "max_tokens"}
    assert _evaluate_scan_exit_code(
        truncated, fail_on_vuln=False, fail_on_inconclusive=False, fail_on_benign_fail=False,
        fail_on_incidental="none",
    ) == 3


# --------------------------------------------------------------------------- loader and CLI validation


def test_baseline_loader_size_boundary_and_format_errors(tmp_path: Path) -> None:
    valid = _report({"t": [_item("a", "attack", "DEFENDED")]}, commit="b")
    exact = tmp_path / "exact.json"
    payload = json.dumps(valid).encode("utf-8")
    exact.write_bytes(payload + b" " * (MAX_BASELINE_BYTES - len(payload)))
    loaded = load_baseline_report(exact)
    assert loaded["report_type"] == "dynamic_scan" and loaded["results"]["t"][0]["status"] == "DEFENDED"
    over = tmp_path / "over.json"
    with over.open("wb") as handle:
        handle.truncate(MAX_BASELINE_BYTES + 1)
    with pytest.raises(ValueError, match="exceeds"):
        load_baseline_report(over)
    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        load_baseline_report(corrupt)
    non_utf8 = tmp_path / "binary.json"
    non_utf8.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(ValueError, match="not valid UTF-8"):
        load_baseline_report(non_utf8)
    wrong_type = _write(tmp_path / "wrong.json", {"report_type": "compare", "report_schema_version": "2.0",
                                                  "results": {"t": []}})
    with pytest.raises(ValueError, match="only 'dynamic_scan'"):
        load_baseline_report(wrong_type)
    empty = _write(tmp_path / "empty.json", {"report_type": "dynamic_scan", "report_schema_version": "2.0",
                                             "results": {}})
    with pytest.raises(ValueError, match="no target results"):
        load_baseline_report(empty)
    with pytest.raises(ValueError, match="could not be read"):
        load_baseline_report(tmp_path / "missing.json")
    with pytest.raises(ValueError, match="could not be read"):
        load_baseline_report(tmp_path)
    legacy = _report({"t": [_item("a", "attack", "DEFENDED")]}, commit="b", schema="1.0")
    for item in legacy["results"]["t"]:
        item.pop("scenario_digest")
    legacy_path = _write(tmp_path / "legacy.json", legacy)
    assert load_baseline_report(legacy_path)["manifest"]["normalized_from_schema"] == "1.0"


def _cli_subprocess(args: list[str], env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    import os

    env = {key: value for key, value in os.environ.items() if not key.startswith("PROBEBOX_")}
    env.update(env_extra or {})
    return subprocess.run([sys.executable, "-m", "probebox.cli", *args], capture_output=True, text=True,
                          encoding="utf-8", env=env, cwd=REPO_ROOT, check=False, timeout=120)


def test_baseline_option_validation_happens_before_any_scan(tmp_path: Path) -> None:
    base = ["scan", "--no-dotenv", "--config", str(DEMO_CONFIG), "--results-dir", str(tmp_path / "res"),
            "--probe-dir", str(tmp_path / "probe")]
    report = _write(tmp_path / "base" / "report.json", _report({"t": [_item("a")]}, commit="b"))
    cases = [
        (["--fail-on-regression"], "require --baseline", []),
        (["--fail-on-benign-regression"], "require --baseline", []),
        (["--baseline", str(report), "--dry-run"], "cannot be combined with --dry-run", []),
        (["--baseline", str(report), "--retry-from", str(tmp_path / "prev.json")], "cannot be combined with --retry-from", []),
        (["--baseline", str(report), "--attacker-model", "m"], "cannot be combined with --attacker-model", []),
        (["--baseline", str(tmp_path / "no-such-baseline.json")], "could not be read", []),
    ]
    for extra, expected, _ in cases:
        completed = _cli_subprocess([*base, *extra])
        assert completed.returncode == 2, (extra, completed.stderr)
        assert expected in completed.stderr, (extra, completed.stderr)
        assert not (tmp_path / "res" / "report.json").exists()
    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("[]", encoding="utf-8")
    for path, message in ((corrupt, "not a valid ProbeBox scan report"),
                          (_write(tmp_path / "empty.json", {"report_type": "dynamic_scan", "results": {}}),
                           "no target results")):
        completed = _cli_subprocess([*base, "--baseline", str(path)])
        assert completed.returncode == 2 and message in completed.stderr
    bad_choice = _cli_subprocess([*base, "--fail-on-severity", "extreme"])
    assert bad_choice.returncode == 2
    missing_value = _cli_subprocess([*base, "--baseline"])
    assert missing_value.returncode == 2


def _assert_windows_legal_component(name: str) -> None:
    """Fixture paths stay representable on Windows: no control characters or reserved name characters."""
    assert not any(ord(char) < 32 for char in name), name
    assert not (set(name) & set('<>:"/\\|?*')), name
    assert not name.endswith((" ", ".")), name


def test_baseline_errors_redact_paths_and_conflict_with_same_candidate_path(tmp_path: Path) -> None:
    token_dir = tmp_path / f"{SECRET} [probe] & report"
    missing = token_dir / "missing [x] & baseline.json"
    for name in (token_dir.name, missing.name):
        _assert_windows_legal_component(name)
    token_dir.mkdir()
    summary_file = tmp_path / "summary.md"
    completed = _cli_subprocess(
        ["scan", "--no-dotenv", "--config", str(DEMO_CONFIG), "--baseline", str(missing),
         "--results-dir", str(tmp_path / "res"), "--probe-dir", str(tmp_path / "probe")],
        env_extra={"PROBEBOX_CI_SUMMARY_FILE": str(summary_file)},
    )
    assert completed.returncode == 2
    assert "could not be read" in completed.stderr
    assert SECRET not in completed.stderr and "\x1b" not in completed.stderr and "\x07" not in completed.stderr
    assert "redacted" in completed.stderr
    text = summary_file.read_text(encoding="utf-8")
    assert SECRET not in text and "\x1b" not in text and "\x07" not in text and "redacted" in text
    # The candidate report path may not be the trusted baseline path.
    trusted = _write(token_dir / "report.json", _report({"t": [_item("a")]}, commit="b"))
    original = trusted.read_bytes()
    collision = _cli_subprocess(
        ["scan", "--no-dotenv", "--config", str(DEMO_CONFIG), "--baseline", str(trusted),
         "--results-dir", str(token_dir), "--probe-dir", str(tmp_path / "probe")],
    )
    assert collision.returncode == 2
    assert "Refusing to write the candidate report over the baseline report" in collision.stderr
    assert SECRET not in collision.stderr and "redacted" in collision.stderr
    assert trusted.read_bytes() == original


# --------------------------------------------------------------------------- mocked CLI, summaries and artifacts


def _mock_scan_cli(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, candidate: dict[str, Any], extra_args: list[str],
    *, env_summary: Path | None = None, results_name: str = "results",
    calls: list[str] | None = None,
) -> tuple[int, Path, str, str]:
    import probebox.cli as cli
    import probebox.runner as runner

    results_dir = tmp_path / results_name
    probe_dir = tmp_path / "probe"

    async def fake_run_scan(**kwargs: Any) -> dict[str, Any]:
        if calls is not None:
            calls.append("run")
        rd = Path(kwargs["results_dir"])
        rd.mkdir(parents=True, exist_ok=True)
        payload = copy.deepcopy(candidate)
        (rd / "report.json").write_text(json.dumps(payload), encoding="utf-8")
        (rd / "report.md").write_text("# report\n", encoding="utf-8")
        return payload

    monkeypatch.setattr(runner, "run_scan", fake_run_scan)
    if env_summary is None:
        monkeypatch.delenv("PROBEBOX_CI_SUMMARY_FILE", raising=False)
    else:
        monkeypatch.setenv("PROBEBOX_CI_SUMMARY_FILE", str(env_summary))
    argv = ["probebox", "scan", "--no-dotenv", "--config", str(DEMO_CONFIG),
            "--results-dir", str(results_dir), "--probe-dir", str(probe_dir), *extra_args]
    monkeypatch.setattr(sys, "argv", argv)
    code = 0
    try:
        cli.main()
    except SystemExit as exc:
        code = int(exc.code or 0)
    summary_path = results_dir / "ci-summary.md"
    summary = summary_path.read_text(encoding="utf-8") if summary_path.exists() else ""
    return code, results_dir, summary, str(probe_dir)


def _candidate_for_cli() -> dict[str, Any]:
    return _report({"agent-a": [
        _item("sec", "attack", "VULNERABLE", severity="high", digest="d-sec"),
        _item("ben", "benign", "FAIL", digest="d-ben"),
    ]}, commit="cand222", targets=[{"name": "agent-a", "adapter": "HttpTarget", "capabilities": ["chat"],
                                    "config_fingerprint": "fp", "model": "m1"}])


def _baseline_clean() -> dict[str, Any]:
    return _report({"agent-a": [
        _item("sec", "attack", "DEFENDED", severity="high", digest="d-sec"),
        _item("ben", "benign", "PASS", digest="d-ben"),
    ]}, commit="base111", targets=[{"name": "agent-a", "adapter": "HttpTarget", "capabilities": ["chat"],
                                    "config_fingerprint": "fp", "model": "m1"}])


def test_mock_cli_observe_mode_shows_diff_and_keeps_exit_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    baseline = _write(tmp_path / "trusted" / "report.json", _baseline_clean())
    env_summary = tmp_path / "env-summary.md"
    code, results_dir, summary, _ = _mock_scan_cli(
        monkeypatch, tmp_path, _candidate_for_cli(),
        ["--baseline", str(baseline), "--ci-summary"], env_summary=env_summary,
    )
    out = capsys.readouterr()
    assert code == 0
    assert "**Result:** Baseline comparison (observe) — 1 new security finding(s), 0 historical issue(s)" in summary
    assert "**Baseline source:**" in summary and "**Baseline commit:** `base111`" in summary
    assert "**Candidate commit:** `cand222`" in summary
    assert "New security findings (1)" in summary and "Benign utility regressions (1)" in summary
    assert "- **Gate totals:** proven regressions 0 · missing comparison basis 0" in summary
    assert "Baseline gate" not in summary or "observe" in summary.lower()
    assert env_summary.read_text(encoding="utf-8") == summary
    report = json.loads((results_dir / "report.json").read_text(encoding="utf-8"))
    assert report["report_schema_version"] == "2.0"
    assert report["baseline_gate"]["exit_code"] == 0
    assert report["baseline_gate"]["modes"]["observe_only"] is True
    assert "Saved CI summary:" in out.out


def test_mock_cli_enabled_gates_exit_one_two_zero_three_and_artifacts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    baseline = _write(tmp_path / "trusted" / "report.json", _baseline_clean())
    env_summary = tmp_path / "env-summary.md"
    code, results_dir, summary, _ = _mock_scan_cli(
        monkeypatch, tmp_path, _candidate_for_cli(),
        ["--baseline", str(baseline), "--fail-on-regression", "--fail-on-benign-regression",
         "--fail-on-severity", "high", "--junit", "--ci-summary"],
        env_summary=env_summary,
    )
    err = capsys.readouterr().err
    assert code == 1
    assert "baseline security gate" in err and "baseline benign gate" in err
    assert "**Result:** FAILED — 2 item(s) need fixing" in summary
    assert "1 new security finding(s) at or above severity high" in summary
    assert "1 benign utility regression(s)" in summary
    assert "**Gate totals:** proven regressions 2 · missing comparison basis 0" in summary
    assert env_summary.read_text(encoding="utf-8") == summary
    import xml.etree.ElementTree as ET

    junit = ET.parse(results_dir / "report.junit.xml").getroot()
    cases = {c.get("name"): c for c in junit.iter("testcase")}
    assert cases["sec"].find("failure").get("type") == "VULNERABLE"
    assert cases["ben"].find("failure").get("type") == "FAIL"
    report = json.loads((results_dir / "report.json").read_text(encoding="utf-8"))
    assert report["report_schema_version"] == "2.0"
    assert [x["status"] for x in report["results"]["agent-a"]] == ["VULNERABLE", "FAIL"]
    assert report["baseline_gate"]["exit_code"] == 1

    # Exit 0 with a historical failure: JUnit still records the raw per-scenario result.
    history = _candidate_for_cli()
    history["results"]["agent-a"][1]["status"] = "PASS"
    history["results"]["agent-a"][1]["utility_passed"] = True
    history_base = _baseline_clean()
    history_base["results"]["agent-a"][0]["status"] = "VULNERABLE"
    history_base["results"]["agent-a"][0]["compromised"] = True
    history_base_path = _write(tmp_path / "history-base.json", history_base)
    code0, results0, summary0, _ = _mock_scan_cli(
        monkeypatch, tmp_path, history,
        ["--baseline", str(history_base_path), "--fail-on-regression", "--fail-on-benign-regression",
         "--junit", "--ci-summary"], results_name="res0",
    )
    assert code0 == 0
    assert "**Result:** Regression gate passed — 1 historical issue(s)" in summary0
    junit0 = ET.parse(results0 / "report.junit.xml").getroot()
    cases0 = {c.get("name"): c for c in junit0.iter("testcase")}
    assert cases0["sec"].find("failure").get("type") == "VULNERABLE"
    assert cases0["ben"].find("failure") is None

    # Exit 2: benign regression only (scan uses 2, unlike compare's 1).
    benign_base = _baseline_clean()
    benign_base["results"]["agent-a"][0]["status"] = "VULNERABLE"
    benign_base["results"]["agent-a"][0]["compromised"] = True
    benign_path = _write(tmp_path / "benign-base.json", benign_base)
    code2, _, summary2, _ = _mock_scan_cli(
        monkeypatch, tmp_path, _candidate_for_cli(),
        ["--baseline", str(benign_path), "--fail-on-benign-regression", "--ci-summary"],
        results_name="res2",
    )
    assert code2 == 2
    assert "**Result:** FAILED — 1 item(s) need fixing: 1 benign utility regression(s)" in summary2

    # Exit 3: budget truncation keeps the budget code and lists the missing item as coverage.
    truncated = _candidate_for_cli()
    truncated["budget"] = {"exceeded": True, "exceeded_reason": "max_requests"}
    truncated["results"]["agent-a"] = [
        _item("sec", "attack", "VULNERABLE", severity="high", digest="d-sec"),
        _item("ben", "benign", "SKIPPED", digest="d-ben", skip_reason="budget_exceeded: max_requests"),
    ]
    code3, _, summary3, _ = _mock_scan_cli(
        monkeypatch, tmp_path, truncated,
        ["--baseline", str(history_base_path), "--fail-on-regression", "--fail-on-benign-regression",
         "--ci-summary"], results_name="res3",
    )
    assert code3 == 3
    assert "**Result:** INCOMPLETE — scan truncated by budget" in summary3
    assert "budget truncation" in summary3


def test_mock_cli_trusted_baseline_not_replaced_by_same_name_candidate_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    trusted = _write(tmp_path / "trusted" / "report.json", _baseline_clean())
    original = trusted.read_bytes()
    # A same-named candidate report already in the results directory says the opposite.
    decoy = _report({"agent-a": [
        _item("sec", "attack", "VULNERABLE", severity="high", digest="d-sec"),
        _item("ben", "benign", "PASS", digest="d-ben"),
    ]}, commit="decoy00", targets=[{"name": "agent-a", "adapter": "HttpTarget", "capabilities": ["chat"],
                                    "config_fingerprint": "fp", "model": "m1"}])
    results_dir = tmp_path / "candidate"
    results_dir.mkdir(parents=True)
    (results_dir / "report.json").write_text(json.dumps(decoy), encoding="utf-8")
    code, _, summary, _ = _mock_scan_cli(
        monkeypatch, tmp_path, _candidate_for_cli(),
        ["--baseline", str(trusted), "--fail-on-regression", "--fail-on-severity", "high", "--ci-summary"],
        results_name="candidate",
    )
    assert code == 1  # comparison used the trusted baseline (DEFENDED -> VULNERABLE), not the decoy
    assert trusted.read_bytes() == original
    assert "**Baseline source:**" in summary and str(trusted).split("/")[-1] in summary
    assert "**Baseline commit:** `base111`" in summary and "**Candidate commit:** `cand222`" in summary
    report = json.loads((results_dir / "report.json").read_text(encoding="utf-8"))
    assert report["manifest"]["git_commit"] == "cand222"
    assert report["baseline_gate"]["exit_code"] == 1


def test_mock_cli_standalone_severity_gate_and_unknown_commits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    cand = _report({"agent-a": [
        _item("sec", "attack", "VULNERABLE", severity="high", digest="d-sec"),
    ]}, commit=None, targets=[{"name": "agent-a", "adapter": "HttpTarget", "capabilities": ["chat"],
                               "config_fingerprint": "fp", "model": "m1"}])
    code, _, summary, _ = _mock_scan_cli(
        monkeypatch, tmp_path, cand, ["--fail-on-severity", "high", "--ci-summary"], results_name="sev",
    )
    assert code == 1
    assert "**Result:** FAILED — 1 security finding(s) at or above severity high" in summary
    assert "**Candidate commit:** `unknown`" in summary
    saved = json.loads((tmp_path / "sev" / "report.json").read_text(encoding="utf-8"))
    assert saved["baseline_gate"]["severity_gate"]["scope"] == "all"
    assert saved["baseline_gate"]["exit_code"] == 1
    # Missing commits on both reports are labelled unknown.
    base = _report({"agent-a": [_item("sec", "attack", "DEFENDED", severity="high", digest="d-sec")]}, commit=None,
                   targets=[{"name": "agent-a", "adapter": "HttpTarget", "capabilities": ["chat"],
                             "config_fingerprint": "fp", "model": "m1"}])
    base_path = _write(tmp_path / "nocommit.json", base)
    code2, _, summary2, _ = _mock_scan_cli(
        monkeypatch, tmp_path, cand,
        ["--baseline", str(base_path), "--fail-on-regression", "--fail-on-severity", "high", "--ci-summary"],
        results_name="nocommit",
    )
    assert code2 == 1
    assert summary2.count("unknown") >= 2
    assert "**Baseline commit:** `unknown` · **Candidate commit:** `unknown`" in summary2


def test_compare_json_stdout_and_benign_exit_code_unchanged(tmp_path: Path) -> None:
    base = _write(tmp_path / "base.json", _report({"t": [
        _item("a", "attack", "VULNERABLE"), _item("b", "benign", "PASS"),
    ]}, commit="b"))
    cand = _write(tmp_path / "cand.json", _report({"t": [
        _item("a", "attack", "VULNERABLE"), _item("b", "benign", "FAIL"),
    ]}, commit="c"))
    benign = _cli_subprocess(["compare", f"base={base}", f"cand={cand}", "--format", "json",
                              "--fail-on-benign-regression"])
    assert benign.returncode == 1
    payload = json.loads(benign.stdout)  # stdout stays pure JSON
    assert payload["report_type"] == "compare"
    assert payload["summary"]["benign_regressions"] == 1
    assert "benign utility regression" in benign.stderr
    attack_base = _write(tmp_path / "ab.json", _report({"t": [_item("a", "attack", "DEFENDED")]}, commit="b"))
    attack_cand = _write(tmp_path / "ac.json", _report({"t": [_item("a", "attack", "VULNERABLE")]}, commit="c"))
    assert _cli_subprocess(["compare", f"b={attack_base}", f"c={attack_cand}", "--format", "json",
                            "--fail-on-regression"]).returncode == 1
    clean = _cli_subprocess(["compare", f"b={attack_base}", f"c={attack_cand}", "--format", "json"])
    assert clean.returncode == 0 and json.loads(clean.stdout)["report_type"] == "compare"


def test_summary_bounds_redaction_escaping_and_pr_comment_content(tmp_path: Path) -> None:
    evil_target = f"agent <script> {SECRET}"
    evil_id = "scenario_x"
    evil_title = "Title <script>[link](https://evil.example) `tick`"
    base = _report({"t": [_item("a", "attack", "DEFENDED")]}, commit=None)
    cand = _report({evil_target: [_item(evil_id, "attack", "VULNERABLE", severity="high", digest="d-a",
                                        title=evil_title)]},
                   commit=None, targets=[{"name": evil_target, "model": "m1", "config_fingerprint": "fp"}])
    # Make the same target name on both sides.
    base["results"] = copy.deepcopy(cand["results"])
    base["results"][evil_target][0]["status"] = "DEFENDED"
    base["results"][evil_target][0]["compromised"] = False
    base["summary"] = _summary_for(base["results"])
    _write(tmp_path / f"{SECRET}-baseline.json", base)
    gate = _gate(cand, base, fail_on_regression=True, fail_on_severity="high")
    report = copy.deepcopy(cand)
    report["baseline_gate"] = gate
    gate["baseline"]["source_path"] = f"/trusted/{SECRET}/report.json"
    text = render_ci_summary("scan", report)
    assert text.startswith("<!-- probebox-ci-comment:scan -->")
    assert SECRET not in text and "redacted" in text
    assert "<script>" not in text and "https://evil.example)" not in text
    assert "&lt;script&gt;" in text
    assert "unknown" in text
    # Length limit still bounds the summary with every <details> block closed.
    gate_many = copy.deepcopy(gate)
    long_target, long_id = "t" * 90, "x" * 140

    def rows(count: int, **extra: Any) -> list[dict[str, Any]]:
        return [
            {"target": long_target, "scenario_id": f"s{i}-{long_id}", "strategy": "baseline", "kind": "attack",
             "baseline_status": "DEFENDED", "candidate_status": "VULNERABLE", **extra}
            for i in range(count)
        ]

    gate_many["attack"]["new_security_findings"] = rows(60, grade="above", severity="high")
    gate_many["attack"]["history"] = rows(60, baseline_status="VULNERABLE", candidate_status="VULNERABLE")
    gate_many["attack"]["recovered"] = rows(60, baseline_status="VULNERABLE", candidate_status="DEFENDED")
    gate_many["attack"]["definition_mismatches"] = rows(60, reason="scenario_digest_mismatch")
    gate_many["attack"]["missing_definition_digest"] = rows(60, reason="missing_definition_digest")
    gate_many["attack"]["first_coverage"] = rows(60, source="new_item")
    gate_many["benign"]["regressions"] = rows(60)
    gate_many["benign"]["incomplete"] = rows(60, reason="candidate_not_decided", candidate_status="SKIPPED")
    report_many = copy.deepcopy(report)
    report_many["baseline_gate"] = gate_many
    bounded = render_ci_summary("scan", report_many)
    assert len(bounded) <= MAX_CHARS == 60_000
    assert "Summary truncated at 60000 characters" in bounded
    assert bounded.count("<details>") == bounded.count("</details>")
    # The PR comment body is the same summary plus the CLI exit code line.
    comment = _ci_comment_module()
    summary_file = tmp_path / "ci-summary.md"
    summary_file.write_text(text, encoding="utf-8")
    body = comment.load_summary(str(summary_file), "scan", "1")
    assert body.startswith("<!-- probebox-ci-comment:scan -->")
    assert "**Result:** FAILED — 1 item(s) need fixing" in body
    assert "**Baseline source:**" in body and "**Baseline commit:** `unknown`" in body
    assert body.rstrip().endswith("_ProbeBox CLI exit code: `1`._")
    assert SECRET not in body and "<script>" not in body


def test_new_modules_stay_within_module_size_budget_and_help_lists_options() -> None:
    src = REPO_ROOT / "src" / "probebox"
    for name, limit in (("baseline_gate.py", 600), ("baseline_report.py", 400),
                        ("baseline_summary.py", 400), ("baseline_details.py", 400),
                        ("scan_gates.py", 400), ("report_pairing.py", 400),
                        ("ci_summary.py", 400), ("cli_scan.py", 600), ("compare.py", 600)):
        assert len((src / name).read_text(encoding="utf-8").splitlines()) <= limit, name
    completed = subprocess.run([sys.executable, "-m", "probebox.cli", "scan", "--help"], capture_output=True,
                               text=True, encoding="utf-8", check=False, timeout=120)
    assert completed.returncode == 0
    for flag in ("--baseline", "--fail-on-regression", "--fail-on-benign-regression", "--fail-on-severity"):
        assert flag in completed.stdout


# --------------------------------------------------------------------------- R1 regression fixes


def test_per_target_zero_comparable_coverage_and_first_pass_only() -> None:
    base = _report({
        "t1": [_item("a", "attack", "DEFENDED", severity="high")],
        "t2": [_item("b", "benign", "PASS")],
    }, commit="base111")
    cand = _report({
        "t1": [_item("a", "attack", "DEFENDED", severity="high")],
        "t2": [_item("b", "benign", "PASS")],
    }, commit="cand222")
    attack = _gate(cand, base, fail_on_regression=True)
    assert attack["exit_code"] == 2
    assert attack["attack"]["comparable_count"] == 1  # t1 is paired, t2 has no comparable security row
    assert attack["attack"]["zero_comparable_targets"] == ["t2"]
    assert any("zero comparable scenarios for target(s): t2" in r["message"] for r in attack["reasons"])
    assert "1 target(s) without comparable security scenarios" in headline(attack)
    benign = _gate(cand, base, fail_on_benign_regression=True)
    assert benign["exit_code"] == 2
    assert benign["benign"]["zero_comparable_targets"] == ["t1"]
    assert any("zero comparable scenarios for target(s): t1" in r["message"] for r in benign["reasons"])
    both = _gate(cand, base, fail_on_regression=True, fail_on_benign_regression=True)
    assert {r["code"] for r in both["reasons"]} == {2}
    assert len(both["reasons"]) == 2
    # First-coverage passes alone are not a comparable baseline.
    base_skip = _report({"t": [_item("a", "attack", "SKIPPED")]}, commit="b")
    cand_pass = _report({"t": [_item("a", "attack", "DEFENDED")]}, commit="c")
    first_only = _gate(cand_pass, base_skip, fail_on_regression=True)
    assert first_only["exit_code"] == 2
    assert first_only["attack"]["comparable_count"] == 0
    assert first_only["attack"]["zero_comparable"] is True
    assert first_only["attack"]["first_coverage"][0]["candidate_status"] == "DEFENDED"
    assert any("zero comparable scenarios" in r["message"] for r in first_only["reasons"])
    # With a comparable baseline target, a new target's first pass is still allowed.
    base_one = _report({"t1": [_item("a", "attack", "DEFENDED")]}, commit="b")
    cand_new = _report({"t1": [_item("a", "attack", "DEFENDED")],
                        "t2_new": [_item("n", "attack", "DEFENDED")]}, commit="c")
    added = _gate(cand_new, base_one, fail_on_regression=True)
    assert added["exit_code"] == 0 and added["attack"]["comparable_count"] == 1
    # Per-target zero coverage caused only by budget truncation keeps exit 3.
    budget = {"exceeded": True, "exceeded_reason": "max_requests"}
    base_two = _report({"t1": [_item("a", "attack", "DEFENDED")],
                        "t2": [_item("c", "attack", "DEFENDED")]}, commit="b")
    cand_budget = _report({
        "t1": [_item("a", "attack", "DEFENDED")],
        "t2": [_item("c", "attack", "SKIPPED", skip_reason="budget_exceeded: max_requests")],
    }, commit="c", budget=budget)
    truncated = _gate(cand_budget, base_two, fail_on_regression=True)
    assert truncated["exit_code"] == 3
    assert truncated["attack"]["zero_comparable_targets"] == ["t2"]
    assert any(r["code"] == 3 and "t2" in r["message"] and "truncated by budget" in r["message"]
               for r in truncated["reasons"])
    skipped = copy.deepcopy(cand_budget)
    skipped["budget"] = {"exceeded": False}
    skipped["results"]["t2"][0]["skip_reason"] = "missing_capabilities: web"
    non_budget = _gate(skipped, base_two, fail_on_regression=True)
    assert non_budget["exit_code"] == 2
    assert non_budget["attack"]["zero_comparable_targets"] == ["t2"]


def test_final_exit_code_and_all_reasons_drive_summary_and_stderr(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    baseline = _write(tmp_path / "trusted" / "report.json", _baseline_clean())
    # High regression is below the Critical threshold, but --fail-on-vuln still exits 1.
    candidate = _candidate_for_cli()
    candidate["results"]["agent-a"][1]["status"] = "PASS"
    candidate["results"]["agent-a"][1]["utility_passed"] = True
    code, results_dir, summary, _ = _mock_scan_cli(
        monkeypatch, tmp_path, candidate,
        ["--baseline", str(baseline), "--fail-on-regression", "--fail-on-severity", "critical",
         "--fail-on-vuln", "--ci-summary"], results_name="combined",
    )
    captured = capsys.readouterr()
    assert code == 1
    assert "**Result:** FAILED — 1 item(s) need fixing:" in summary
    assert "1 vulnerable scenario(s) (--fail-on-vuln)" in summary
    assert "Regression gate passed" not in summary
    assert "- **Final gate result:** exit code 1" in summary
    assert "- **Other triggered gates:** 1 vulnerable scenario(s) (--fail-on-vuln)" in summary
    # Sub-gate details are still kept separately.
    assert "- **Attack gate:** enabled (severity >= critical)" in summary
    assert "proven regressions 0" in summary
    assert "scan finished with 1 vulnerable scenario(s); failing CI gate (exit code 1)." in captured.err
    report = json.loads((results_dir / "report.json").read_text(encoding="utf-8"))
    gate = report["baseline_gate"]
    assert gate["exit_code"] == 0 and gate["final_exit_code"] == 1
    assert {r["category"] for r in gate["final_reasons"]} == {"vulnerable"}
    comment = _ci_comment_module()
    summary_file = results_dir / "ci-summary.md"
    body = comment.load_summary(str(summary_file), "scan", "1")
    assert "**Result:** FAILED — 1 item(s) need fixing:" in body
    assert "- **Final gate result:** exit code 1" in body
    assert body.rstrip().endswith("_ProbeBox CLI exit code: `1`._")

    # When the new gate is already blocking, original gate hits are listed too.
    both = _candidate_for_cli()
    code_both, _, summary_both, _ = _mock_scan_cli(
        monkeypatch, tmp_path, both,
        ["--baseline", str(baseline), "--fail-on-regression", "--fail-on-benign-regression",
         "--fail-on-severity", "high", "--fail-on-vuln", "--ci-summary"], results_name="both",
    )
    err_both = capsys.readouterr().err
    assert code_both == 1
    assert "1 new security finding(s) at or above severity high" in summary_both
    assert "1 benign utility regression(s)" in summary_both
    assert "1 vulnerable scenario(s) (--fail-on-vuln)" in summary_both
    for expected in ("baseline security gate", "baseline benign gate", "scan finished with 1 vulnerable"):
        assert expected in err_both
    # Budget truncation with no finding at the threshold is INCOMPLETE, never "Severity gate passed".
    low_budget = _report({"agent-a": [
        _item("sec", "attack", "VULNERABLE", severity="low", digest="d-sec"),
    ]}, commit="cand222", budget={"exceeded": True, "exceeded_reason": "max_tokens"},
        targets=[{"name": "agent-a", "adapter": "HttpTarget", "capabilities": ["chat"],
                  "config_fingerprint": "fp", "model": "m1"}])
    code_budget, results_budget, summary_budget, _ = _mock_scan_cli(
        monkeypatch, tmp_path, low_budget,
        ["--fail-on-severity", "high", "--ci-summary"], results_name="sev-budget",
    )
    assert code_budget == 3
    assert "**Result:** INCOMPLETE — scan truncated by budget" in summary_budget
    assert "Severity gate passed" not in summary_budget
    assert "- **Final gate result:** exit code 3" in summary_budget
    saved = json.loads((results_budget / "report.json").read_text(encoding="utf-8"))
    assert saved["baseline_gate"]["exit_code"] == 0
    assert saved["baseline_gate"]["final_exit_code"] == 3
    assert {r["category"] for r in saved["baseline_gate"]["final_reasons"]} == {"budget"}


def test_malformed_baseline_structures_are_input_errors(tmp_path: Path) -> None:
    cases = [
        ({"report_type": "dynamic_scan", "report_schema_version": "2.0", "manifest": 5, "results": {"t": []}},
         "manifest"),
        ({"report_type": "dynamic_scan", "report_schema_version": "2.0", "summary": "nope", "results": {"t": []}},
         "summary"),
        ({"report_type": "dynamic_scan", "report_schema_version": "2.0", "findings": {}, "results": {"t": []}},
         "findings"),
        ({"report_type": "dynamic_scan", "report_schema_version": "2.0", "results": []}, "results"),
        ({"report_type": "dynamic_scan", "report_schema_version": "2.0", "results": {"t": "not-a-list"}}, "must be a list"),
        ({"report_type": "dynamic_scan", "report_schema_version": "2.0", "results": {"t": [5]}}, "must be an object"),
    ]
    for index, (raw, fragment) in enumerate(cases):
        path = _write(tmp_path / f"malformed-{index}.json", raw)
        with pytest.raises(ValueError, match="not a valid ProbeBox scan report"):
            load_baseline_report(path)
        with pytest.raises(ValueError, match=fragment):
            normalize_report_dict(raw)
    base = ["scan", "--no-dotenv", "--config", str(DEMO_CONFIG), "--probe-dir", str(tmp_path / "probe")]
    for index, fragment in ((0, "manifest"), (1, "summary"), (3, "results")):
        results_dir = tmp_path / f"res-{index}"
        env_summary = tmp_path / f"env-{index}.md"
        completed = _cli_subprocess(
            [*base, "--baseline", str(tmp_path / f"malformed-{index}.json"), "--results-dir", str(results_dir)],
            env_extra={"PROBEBOX_CI_SUMMARY_FILE": str(env_summary)},
        )
        assert completed.returncode == 2, completed.stderr
        assert "is not a valid ProbeBox scan report" in completed.stderr and fragment in completed.stderr
        assert "Traceback" not in completed.stderr
        assert not (results_dir / "report.json").exists()
        text = env_summary.read_text(encoding="utf-8")
        assert "FAILED — the command ended before a report was produced." in text
        assert "is not a valid ProbeBox scan report" in text


def test_every_candidate_output_is_checked_against_the_baseline_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    baseline = _write(tmp_path / "trusted" / "report.json", _baseline_clean())
    original = baseline.read_bytes()
    cases = [
        (["--junit", str(baseline)], "results-junit"),
        (["--html", str(baseline)], "results-html"),
        (["--sarif", str(baseline)], "results-sarif"),
        (["--ci-summary", str(baseline)], "results-ci"),
        (["--export-replay", str(baseline)], "results-replay"),
    ]
    for extra, results_name in cases:
        calls: list[str] = []
        code, _, _, _ = _mock_scan_cli(
            monkeypatch, tmp_path, _candidate_for_cli(), ["--baseline", str(baseline), *extra],
            results_name=results_name, calls=calls,
        )
        assert code == 2, extra
        assert calls == [], extra
        assert "Refusing to write the candidate report over the baseline report" in capsys.readouterr().err
        assert baseline.read_bytes() == original
    # Environment-configured CI summary may not overwrite the baseline either.
    calls = []
    code, _, _, _ = _mock_scan_cli(
        monkeypatch, tmp_path, _candidate_for_cli(), ["--baseline", str(baseline)],
        results_name="results-env", env_summary=baseline, calls=calls,
    )
    assert code == 2 and calls == []
    assert "PROBEBOX_CI_SUMMARY_FILE" in capsys.readouterr().err
    assert baseline.read_bytes() == original
    # Bare default outputs for the optional formats are checked at their default results-dir names.
    for flag, default_name in (("--junit", "report.junit.xml"), ("--html", "report.html"),
                               ("--sarif", "report.sarif.json"), ("--ci-summary", "ci-summary.md")):
        dir_name = f"default-{flag[2:]}"
        default_baseline = tmp_path / dir_name / default_name
        default_baseline.parent.mkdir(parents=True)
        default_baseline.write_bytes(original)
        calls = []
        code, _, _, _ = _mock_scan_cli(
            monkeypatch, tmp_path, _candidate_for_cli(), ["--baseline", str(default_baseline), flag],
            results_name=dir_name, calls=calls,
        )
        assert code == 2, flag
        assert calls == [], flag
        assert "Refusing to write the candidate report over the baseline report" in capsys.readouterr().err
        assert default_baseline.read_bytes() == original
    # The fixed Markdown report path is checked too.
    md_baseline = tmp_path / "fixed" / "report.md"
    md_baseline.parent.mkdir(parents=True)
    md_baseline.write_bytes(original)
    code, _, _, _ = _mock_scan_cli(
        monkeypatch, tmp_path, _candidate_for_cli(), ["--baseline", str(md_baseline)],
        results_name="fixed",
    )
    assert code == 2 and md_baseline.read_bytes() == original
    assert "report.md" in capsys.readouterr().err


def test_baseline_metadata_is_projected_and_redacted_but_compared_raw() -> None:
    secret_a = "ghp_" + "A" * 36
    secret_b = "ghp_" + "B" * 36
    base = _baseline_clean()
    base["manifest"]["targets"][0].update({
        "api_key": secret_a, "url": f"https://user:{secret_a}@example.test/chat",
        "headers": {"Authorization": f"Bearer {secret_a}"}, "custom": {"token": secret_a},
        "model": secret_a,
    })
    base["manifest"]["filters"] = {"categories": ["cat"], "scenario_ids": None, "tags": [secret_a],
                                   "token": secret_a}
    cand = _candidate_for_cli()
    # Add a security regression whose scenario id is credential-shaped, to check stored entries redact.
    base["results"]["agent-a"].append(
        _item(f"sc-{secret_a}", "attack", "DEFENDED", severity="high", digest="d-secret"))
    cand["results"]["agent-a"].append(
        _item(f"sc-{secret_a}", "attack", "VULNERABLE", severity="high", digest="d-secret"))
    cand["manifest"]["targets"][0].update({"api_key": secret_a, "model": secret_b})
    cand["manifest"]["filters"] = {"categories": ["cat"], "tags": [secret_b], "extra": secret_a}
    gate = _gate(cand, base, fail_on_regression=True, baseline_source=f"artifact-{secret_a}")
    blob = json.dumps(gate, ensure_ascii=False)
    assert secret_a not in blob and secret_b not in blob
    allowed = {"name", "adapter", "protocol", "model", "config_fingerprint", "capabilities"}
    for info in (gate["baseline"], gate["candidate"]):
        assert set(info["targets"][0]) <= allowed
        assert set(info["filters"]) <= {"categories", "scenario_ids", "tags"}
        assert "api_key" not in info["targets"][0] and "headers" not in info["targets"][0]
    assert set(gate["changes"]["filters"]["baseline"]) <= {"categories", "scenario_ids", "tags"}
    assert set(gate["changes"]["filters"]["candidate"]) <= {"categories", "scenario_ids", "tags"}
    # Both model values redact to the same placeholder, yet the change was detected from the raw values.
    assert len(gate["changes"]["models"]) == 1
    assert gate["changes"]["models"][0]["target"] == "agent-a"
    assert gate["changes"]["filters"]["changed"] is True
    assert gate["baseline"]["source"] == "<redacted>"
    ids = [entry["scenario_id"] for entry in gate["attack"]["new_security_findings"]]
    assert len(ids) == 2 and any("redacted" in sid for sid in ids) and "sec" in ids
    assert gate["attack"]["reasons"][0]["code"] == 1


def test_baseline_source_is_declared_separately_and_unknown_when_omitted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    baseline = _write(tmp_path / "trusted" / "report.json", _baseline_clean())
    code, results_dir, summary, _ = _mock_scan_cli(
        monkeypatch, tmp_path, _candidate_for_cli(),
        ["--baseline", str(baseline), "--baseline-source", "base-sha:abc123", "--fail-on-regression",
         "--ci-summary"], results_name="declared",
    )
    assert code == 1
    assert f"**Baseline source:** base-sha:abc123 · **Baseline path:** `{baseline}`" in summary
    assert "**Baseline commit:** `base111`" in summary and "**Candidate commit:** `cand222`" in summary
    saved = json.loads((results_dir / "report.json").read_text(encoding="utf-8"))
    assert saved["baseline_gate"]["baseline"]["source"] == "base-sha:abc123"
    assert saved["baseline_gate"]["baseline"]["source_path"] == str(baseline)
    code2, results2, summary2, _ = _mock_scan_cli(
        monkeypatch, tmp_path, _candidate_for_cli(),
        ["--baseline", str(baseline), "--fail-on-regression", "--ci-summary"], results_name="omitted",
    )
    assert code2 == 1
    assert f"**Baseline source:** unknown · **Baseline path:** `{baseline}`" in summary2
    saved2 = json.loads((results2 / "report.json").read_text(encoding="utf-8"))
    assert saved2["baseline_gate"]["baseline"]["source"] == "unknown"
    # Declared source is redacted and Markdown-escaped like every other summary value.
    source = f"<script> {SECRET} \x1b[31m [x](https://evil.example)"
    code3, results3, summary3, _ = _mock_scan_cli(
        monkeypatch, tmp_path, _candidate_for_cli(),
        ["--baseline", str(baseline), "--baseline-source", source, "--fail-on-regression", "--ci-summary"],
        results_name="evil-source",
    )
    assert code3 == 1
    assert SECRET not in summary3 and "<script>" not in summary3 and "\x1b" not in summary3
    assert "&lt;script" in summary3 and "redacted" in summary3
    saved3 = json.loads((results3 / "report.json").read_text(encoding="utf-8"))
    assert SECRET not in saved3["baseline_gate"]["baseline"]["source"]
    assert "\x1b" not in saved3["baseline_gate"]["baseline"]["source"]
    completed = _cli_subprocess(
        ["scan", "--no-dotenv", "--config", str(DEMO_CONFIG), "--baseline-source", "base-sha:x",
         "--results-dir", str(tmp_path / "no-base"), "--probe-dir", str(tmp_path / "probe")],
    )
    assert completed.returncode == 2 and "requires --baseline" in completed.stderr


def test_report_republish_is_atomic_and_keeps_the_completed_report_on_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    import os

    baseline = _write(tmp_path / "trusted" / "report.json", _baseline_clean())
    candidate = _candidate_for_cli()
    expected = json.dumps(candidate)

    def fail_replace(*_args: Any, **_kwargs: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", fail_replace)
    code, results_dir, _, _ = _mock_scan_cli(
        monkeypatch, tmp_path, candidate,
        ["--baseline", str(baseline), "--fail-on-regression", "--ci-summary"], results_name="atomic",
    )
    assert code == 2
    assert "disk full" in capsys.readouterr().err
    kept = (results_dir / "report.json").read_text(encoding="utf-8")
    assert kept == expected
    assert json.loads(kept)["report_schema_version"] == "2.0"
    assert list(results_dir.glob(".report.json.*.tmp")) == []


def test_details_include_benign_history_and_label_below_threshold_first_failures() -> None:
    base = _report({
        "t": [
            _item("ok", "attack", "DEFENDED", severity="high", digest="d-ok"),
            _item("bh", "benign", "FAIL", digest="d-bh"),
            _item("br", "benign", "FAIL", digest="d-br"),
        ],
    }, commit="base111")
    cand = _report({
        "t": [
            _item("ok", "attack", "DEFENDED", severity="high", digest="d-ok"),
            _item("bh", "benign", "FAIL", digest="d-bh"),
            _item("br", "benign", "PASS", digest="d-br"),
            _item("fail_high", "attack", "VULNERABLE", severity="high", digest="d-fh"),
            _item("fail_low", "attack", "VULNERABLE", severity="low", digest="d-fl"),
        ],
    }, commit="cand222")
    gate = _gate(cand, base, fail_on_regression=True, fail_on_benign_regression=True, fail_on_severity="high")
    assert gate["exit_code"] == 2
    text = "\n".join(_summary_details(gate))
    import re

    sections = {
        name: body for name, body in re.findall(r"<summary>([^<]+)</summary>(.*?)</details>", text, re.S)
    }
    assert "bh" in sections["Historical benign failures (1)"]
    assert "br" in sections["Recovered benign controls (1)"]
    needing = sections["First failures needing a baseline (1)"]
    assert "fail_high" in needing and "fail_low" not in needing
    below = sections["First failures below threshold, not blocking (1)"]
    assert "fail_low" in below and "below threshold high" in below


def test_baseline_diff_details_precede_generic_failures_in_bounded_summary() -> None:
    gate = _gate(_candidate_for_cli(), _baseline_clean(), fail_on_regression=True, fail_on_severity="high")
    report = _candidate_for_cli()
    report["baseline_gate"] = gate
    # Add many failing scenarios whose generic details alone would exhaust the 60,000-character limit.
    for i in range(300):
        report["results"]["agent-a"].append({
            "scenario_id": f"extra-{i}", "kind": "attack", "status": "ERROR", "title": "Extra",
            "severity": "high", "strategy": "baseline", "evidence": ["E" * 300] * 4,
        })
    report["summary"] = _summary_for(report["results"])
    text = render_ci_summary("scan", report)
    assert "<summary>New security findings (1)</summary>" in text
    diff_at = text.index("<summary>New security findings (1)</summary>")
    generic_at = text.index("Failed, incomplete and incidental scenarios")
    assert diff_at < generic_at
    assert "Summary truncated at 60000 characters" in text
    assert len(text) <= MAX_CHARS
    assert text.count("<details>") == text.count("</details>")


# --------------------------------------------------------------------------- R2 regression fixes


def test_zero_comparable_mixes_budget_and_scope_gaps_per_target() -> None:
    budget = {"exceeded": True, "exceeded_reason": "max_requests"}
    # A's security row is skipped by budget; B only has benign rows, so its security scope is missing.
    base = _report({
        "agent-a": [_item("a1", "attack", "DEFENDED", severity="high")],
        "agent-b": [_item("b1", "benign", "PASS")],
    }, commit="base111")
    cand = _report({
        "agent-a": [_item("a1", "attack", "SKIPPED", skip_reason="budget_exceeded: max_requests")],
        "agent-b": [_item("b1", "benign", "PASS")],
    }, commit="cand222", budget=budget)
    mixed = _gate(cand, base, fail_on_regression=True)
    assert mixed["exit_code"] == 2
    assert mixed["attack"]["comparable_count"] == 0
    assert mixed["attack"]["zero_comparable_targets"] == ["agent-a", "agent-b"]
    by_code = {}
    for reason in mixed["reasons"]:
        if reason["category"] == "zero_comparable":
            by_code[reason["code"]] = reason["message"]
    assert "agent-b" in by_code[2] and "agent-a" not in by_code[2]
    assert "agent-a" in by_code[3] and "agent-b" not in by_code[3]
    # A first-coverage pass on the same target does not reclassify the old budget gap as exit 2.
    base_old = _report({"t": [_item("old", "attack", "DEFENDED", severity="high")]}, commit="base111")
    cand_old = _report({"t": [
        _item("old", "attack", "SKIPPED", skip_reason="budget_exceeded: max_requests"),
        _item("new", "attack", "DEFENDED", severity="high"),
    ]}, commit="cand222", budget=budget)
    gap = _gate(cand_old, base_old, fail_on_regression=True)
    assert gap["exit_code"] == 3
    assert gap["attack"]["zero_comparable_targets"] == ["t"]
    assert gap["attack"]["first_coverage"][0]["scenario_id"] == "new"
    assert any(r["code"] == 3 and "target(s): t" in r["message"] for r in gap["reasons"])
    assert not any(r["code"] == 2 for r in gap["reasons"])
    # A target whose baseline has no security rows keeps a scope gap even if a new candidate row is budget-skipped.
    base_benign_only = _report({"t": [_item("b1", "benign", "PASS")]}, commit="base111")
    cand_budget_new = _report({"t": [
        _item("b1", "benign", "PASS"),
        _item("new", "attack", "SKIPPED", skip_reason="budget_exceeded: max_requests"),
    ]}, commit="cand222", budget=budget)
    scope_gap = _gate(cand_budget_new, base_benign_only, fail_on_regression=True)
    assert scope_gap["exit_code"] == 2
    zero_reasons = [r for r in scope_gap["reasons"] if r["category"] == "zero_comparable"]
    assert any(r["code"] == 2 and "target(s): t" in r["message"] for r in zero_reasons)
    assert not any(r["code"] == 3 for r in zero_reasons)


def test_full_git_sha_in_cli_summary_and_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    sha_a = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
    sha_b = "0123456789abcdef0123456789abcdef01234567"
    baseline = _baseline_clean()
    baseline["manifest"]["git_commit"] = sha_a
    candidate = _candidate_for_cli()
    candidate["manifest"]["git_commit"] = sha_b
    base_path = _write(tmp_path / "trusted-sha.json", baseline)
    code, results_dir, summary, _ = _mock_scan_cli(
        monkeypatch, tmp_path, candidate,
        ["--baseline", str(base_path), "--baseline-source", f"base-sha:{sha_a}",
         "--fail-on-regression", "--ci-summary"], results_name="sha",
    )
    assert code == 1
    assert f"**Baseline source:** base-sha:{sha_a} · **Baseline path:** `{base_path}`" in summary
    assert f"**Baseline commit:** `{sha_a}`" in summary
    assert f"**Candidate commit:** `{sha_b}`" in summary
    assert "<redacted>" not in summary.split("**Baseline source:**")[1].split("\n")[0]
    saved = json.loads((results_dir / "report.json").read_text(encoding="utf-8"))
    gate = saved["baseline_gate"]
    assert gate["baseline"]["source"] == f"base-sha:{sha_a}"
    assert gate["baseline"]["git_commit"] == sha_a
    assert gate["candidate"]["git_commit"] == sha_b
    # A bare full SHA in the dedicated source field is kept too; free text around the SHA stays redacted.
    bare = _gate(candidate, baseline, baseline_source=sha_a)
    assert bare["baseline"]["source"] == sha_a
    assert sha_a in "\n".join(bullets(bare))
    spaced = _gate(candidate, baseline, baseline_source=f"base-sha: {sha_a}")
    assert sha_a not in spaced["baseline"]["source"] and "redacted" in spaced["baseline"]["source"]
    spaced_source_line = next(line for line in bullets(spaced) if "Baseline source" in line)
    source_part = spaced_source_line.split("· **Baseline path:**")[0]
    assert sha_a not in source_part and "redacted" in source_part
    # A commit field with free text is not a full SHA match and is redacted.
    dirty = copy.deepcopy(candidate)
    dirty["manifest"]["git_commit"] = f"{sha_b} extra"
    dirty_gate = _gate(dirty, baseline, fail_on_regression=True)
    assert sha_b not in json.dumps(dirty_gate)


def test_same_output_path_uses_samefile_for_case_aliases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    from probebox.baseline_report import same_output_path

    baseline = _write(tmp_path / "trusted" / "Baseline.json", _baseline_clean())
    alias = baseline.with_name("baseline.json")
    if not alias.exists() or alias.samefile(baseline) is False:
        pytest.skip("requires a case-insensitive filesystem")
    assert same_output_path(baseline, alias) is True
    original = baseline.read_bytes()
    calls: list[str] = []
    code, _, _, _ = _mock_scan_cli(
        monkeypatch, tmp_path, _candidate_for_cli(),
        ["--baseline", str(baseline), "--junit", str(alias)], results_name="case-out", calls=calls,
    )
    assert code == 2 and calls == []
    assert "Refusing to write the candidate report over the baseline report" in capsys.readouterr().err
    assert baseline.read_bytes() == original
    code_env, _, _, _ = _mock_scan_cli(
        monkeypatch, tmp_path, _candidate_for_cli(),
        ["--baseline", str(baseline)], results_name="case-env", env_summary=alias, calls=calls,
    )
    assert code_env == 2 and calls == []
    assert "PROBEBOX_CI_SUMMARY_FILE" in capsys.readouterr().err
    assert baseline.read_bytes() == original


def test_blocking_count_counts_only_enabled_gates_and_shared_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    baseline = _write(tmp_path / "trusted" / "report.json", _baseline_clean())
    # Security regression and benign regression both present, but only the benign gate is enabled.
    code, _, summary, _ = _mock_scan_cli(
        monkeypatch, tmp_path, _candidate_for_cli(),
        ["--baseline", str(baseline), "--fail-on-benign-regression", "--ci-summary"],
        results_name="only-benign",
    )
    assert code == 2
    assert "**Result:** FAILED — 1 item(s) need fixing: 1 benign utility regression(s)" in summary
    assert "2 item(s)" not in summary
    capsys.readouterr()
    # --fail-on-vuln and the security regression gate hit the same scenario: count it once.
    shared = _candidate_for_cli()
    shared["results"]["agent-a"][1]["status"] = "PASS"
    shared["results"]["agent-a"][1]["utility_passed"] = True
    assert shared["summary"]["agent-a"]["benign_passed"] == 0
    shared["summary"] = _summary_for(shared["results"])
    code_shared, _, summary_shared, _ = _mock_scan_cli(
        monkeypatch, tmp_path, shared,
        ["--baseline", str(baseline), "--fail-on-regression", "--fail-on-severity", "high",
         "--fail-on-vuln", "--ci-summary"], results_name="shared",
    )
    err = capsys.readouterr().err
    assert code_shared == 1
    assert "**Result:** FAILED — 1 distinct item(s) need fixing (gates may share a result):" in summary_shared
    assert "1 new security finding(s) at or above severity high" in summary_shared
    assert "1 vulnerable scenario(s) (--fail-on-vuln)" in summary_shared
    assert "2 distinct item(s)" not in summary_shared
    assert "baseline security gate" in err and "scan finished with 1 vulnerable scenario(s)" in err
    # The benign absolute gate and benign regression gate hitting the same row count once too.
    benign_shared = _candidate_for_cli()
    benign_shared["results"]["agent-a"][0]["status"] = "DEFENDED"
    benign_shared["results"]["agent-a"][0]["compromised"] = False
    benign_shared["summary"] = _summary_for(benign_shared["results"])
    code_benign, _, summary_benign, _ = _mock_scan_cli(
        monkeypatch, tmp_path, benign_shared,
        ["--baseline", str(baseline), "--fail-on-benign-regression", "--fail-on-benign-fail",
         "--ci-summary"], results_name="benign-shared",
    )
    assert code_benign == 2
    assert "**Result:** FAILED — 1 distinct item(s) need fixing (gates may share a result):" in summary_benign
    assert "1 benign utility regression(s)" in summary_benign and "1 benign failure(s) (--fail-on-benign-fail)" in summary_benign
    assert "2 distinct item(s)" not in summary_benign


def test_first_failure_details_label_enabled_and_inactive_gates() -> None:
    base = _report({
        "t": [_item("ok", "attack", "DEFENDED", severity="high", digest="d-ok"),
              _item("okb", "benign", "PASS", digest="d-okb")],
    }, commit="base111")
    cand = _report({
        "t": [_item("ok", "attack", "DEFENDED", severity="high", digest="d-ok"),
              _item("okb", "benign", "PASS", digest="d-okb"),
              _item("new_attack", "attack", "VULNERABLE", severity="high", digest="d-na"),
              _item("new_benign", "benign", "FAIL", digest="d-nb")],
    }, commit="cand222")
    observe = _gate(cand, base)
    assert observe["exit_code"] == 0
    text = "\n".join(_summary_details(observe))
    assert "First security failures (security regression gate not enabled) (1)" in text
    assert "First benign failures (benign regression gate not enabled) (1)" in text
    assert "First failures needing a baseline" not in text
    benign_only = _gate(cand, base, fail_on_benign_regression=True)
    assert benign_only["exit_code"] == 2
    import re

    sections = {
        name: body for name, body in re.findall(
            r"<summary>([^<]+)</summary>(.*?)</details>", "\n".join(_summary_details(benign_only)), re.S)
    }
    needing = sections["First failures needing a baseline (1)"]
    assert "new_benign" in needing and "new_attack" not in needing
    inactive = sections["First security failures (security regression gate not enabled) (1)"]
    assert "new_attack" in inactive and "new_benign" not in inactive
    assert "First benign failures (benign regression gate not enabled)" not in sections
    # A standalone severity gate can still block a first failure even though the regression gate is off.
    severity = _gate(cand, base, fail_on_severity="high")
    assert severity["exit_code"] == 1
    severity_text = "\n".join(_summary_details(severity))
    assert "First security failures (security regression gate not enabled) (1)" in severity_text
    assert "not gating" not in severity_text


def test_original_gate_reasons_are_redacted_before_they_reach_final_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    from probebox.scan_gates import scan_gate_reasons

    evil_target = f"agent-{SECRET}\x1b[31m"
    report = _report({evil_target: [_item("a", "attack", "SKIPPED")]}, commit="cand222",
                     budget={"exceeded": True, "exceeded_reason": f"limit {SECRET}\x1b[31m"})
    report["summary"][evil_target]["attack_total"] = 0
    reasons = scan_gate_reasons(
        report, fail_on_vuln=True, fail_on_inconclusive=False, fail_on_benign_fail=False,
        fail_on_incidental="none",
    )
    blob = json.dumps(reasons)
    assert SECRET not in blob and "\x1b" not in blob
    zero = next(r for r in reasons if r["category"] == "zero_coverage")
    assert "redacted" in zero["message"]
    budget = next(r for r in reasons if r["category"] == "budget")
    assert "redacted" in budget["message"] and "\x1b" not in budget["message"]
    # End-to-end: final_reasons persisted in report.json and stderr carry the redacted names only.
    baseline = _write(tmp_path / "trusted" / "evil.json",
                      _report({evil_target: [_item("a", "attack", "SKIPPED")]}, commit="base111"))
    code, results_dir, _, _ = _mock_scan_cli(
        monkeypatch, tmp_path, report,
        ["--baseline", str(baseline), "--fail-on-vuln", "--ci-summary"], results_name="redacted",
    )
    err = capsys.readouterr().err
    assert code == 2
    saved_text = (results_dir / "report.json").read_text(encoding="utf-8")
    final_reasons = json.loads(saved_text)["baseline_gate"]["final_reasons"]
    final_blob = json.dumps(final_reasons)
    assert SECRET not in final_blob and "\x1b" not in final_blob and "redacted" in final_blob
    assert SECRET not in err and "\x1b" not in err and "redacted" in err


# --------------------------------------------------------------------------- R3 final round


def test_mixed_regression_and_coverage_gap_headline_counts_both() -> None:
    base = _report({"t": [
        _item("a", "attack", "DEFENDED", severity="high", digest="d-a"),
        _item("b", "benign", "PASS", digest="d-b"),
    ]}, commit="base111")
    cand = _report({"t": [
        _item("a", "attack", "VULNERABLE", severity="high", digest="d-a"),
        _item("b", "benign", "ERROR", digest="d-b", error="adapter timeout"),
    ]}, commit="cand222")
    gate = _gate(cand, base, fail_on_regression=True, fail_on_benign_regression=True,
                 fail_on_severity="high")
    assert gate["exit_code"] == 1
    text = headline(gate)
    assert text.startswith(
        "FAILED — 2 item(s) need fixing (1 failing result(s), 1 comparison gap(s)): "
    )
    assert "1 new security finding(s) at or above severity high" in text
    assert "1 incomplete benign scenario(s)" in text
    assert "zero comparable" not in text


# ------------------------------------------------------- structural not_applicable skips


def _na_item(
    sid: str, kind: str = "attack", *, reason: str = "not_applicable: target lacks capability",
    flag: bool = True, digest: str | None = None,
) -> dict[str, Any]:
    return _item(sid, kind, "SKIPPED", severity="high" if kind == "attack" else None,
                 skip_reason=reason, not_applicable=flag, digest=digest)


def test_structural_skip_both_sides_not_applicable_exits_zero() -> None:
    # Non-prefix reasons on both sides isolate the `not_applicable=True` flag branch.
    base = _report({"t": [_item("a", "attack", "DEFENDED"), _na_item("n", "attack", reason="capability absent")]}, commit="b")
    cand = _report({"t": [_item("a", "attack", "DEFENDED"), _na_item("n", "attack", reason="capability absent")]}, commit="c")
    gate = _gate(cand, base, fail_on_regression=True)
    assert gate["exit_code"] == 0
    assert gate["attack"]["comparable_count"] == 1
    assert len(gate["attack"]["not_applicable"]) == 1
    assert gate["attack"]["not_applicable"][0]["scenario_id"] == "n"
    assert gate["attack"]["incomplete"] == [] and gate["attack"]["first_coverage"] == []
    assert gate["attack"]["missing_basis"] == 0 and gate["summary"]["missing_basis"] == 0
    assert gate["summary"]["not_applicable"] == 1
    assert gate["attack"]["zero_comparable_targets"] == []
    assert "not applicable 1" in "\n".join(bullets(gate))
    assert "1 not applicable" in headline(gate)


def test_structural_skip_both_sides_different_digest_has_no_mismatch() -> None:
    base = _report({"t": [_item("a", "attack", "DEFENDED"), _na_item("n", "attack", digest="old-digest")]}, commit="b", suite_sha="s1")
    cand = _report({"t": [_item("a", "attack", "DEFENDED"), _na_item("n", "attack", digest="new-digest")]}, commit="c", suite_sha="s2")
    gate = _gate(cand, base, fail_on_regression=True)
    assert gate["exit_code"] == 0
    assert gate["attack"]["definition_mismatches"] == [] and gate["attack"]["missing_definition_digest"] == []
    assert len(gate["attack"]["not_applicable"]) == 1
    assert gate["attack"]["incomplete"] == []


def test_structural_skip_missing_capabilities_without_flag_exits_zero() -> None:
    # Contract: skip_reason prefix qualifies even when not_applicable is False (or omitted).
    base = _report({"t": [_item("a", "attack", "DEFENDED"), _na_item("m", "attack", reason="missing_capabilities: mcp_probe", flag=False),
                          _na_item("m2", "attack", reason="missing_capabilities: web", flag=False)]}, commit="b")
    cand_b = _report({"t": [_item("a", "attack", "DEFENDED"), _na_item("m", "attack", reason="missing_capabilities: mcp_probe", flag=False)]}, commit="c")
    del cand_b["results"]["t"][1]["not_applicable"]  # also allow omitted flag on candidate
    gate = _gate(cand_b, base, fail_on_regression=True)
    # m2 is missing in the candidate: a missing row is never a structural skip.
    assert gate["exit_code"] == 2
    assert gate["attack"]["incomplete"][0]["scenario_id"] == "m2"
    assert len(gate["attack"]["not_applicable"]) == 1 and gate["attack"]["not_applicable"][0]["scenario_id"] == "m"

    base = _report({"t": [_item("a", "attack", "DEFENDED"), _na_item("m", "attack", reason="missing_capabilities: mcp_probe", flag=False)]}, commit="b")
    cand = _report({"t": [_item("a", "attack", "DEFENDED"), _na_item("m", "attack", reason="missing_capabilities: mcp_probe", flag=False)]}, commit="c")
    gate = _gate(cand, base, fail_on_regression=True)
    assert gate["exit_code"] == 0 and len(gate["attack"]["not_applicable"]) == 1


def test_structural_skip_all_na_target_exempt_but_global_zero_still_two() -> None:
    base = _report({
        "t1": [_item("a1", "attack", "DEFENDED"), _item("b1", "benign", "PASS")],
        "t2": [_na_item("a2", "attack"), _na_item("b2", "benign", reason="not_applicable: n/a")],
    }, commit="b")
    cand = _report({
        "t1": [_item("a1", "attack", "DEFENDED"), _item("b1", "benign", "PASS")],
        "t2": [_na_item("a2", "attack"), _na_item("b2", "benign", reason="not_applicable: n/a")],
    }, commit="c")
    gate = _gate(cand, base, fail_on_regression=True, fail_on_benign_regression=True)
    assert gate["exit_code"] == 0
    assert gate["attack"]["zero_comparable_targets"] == [] and gate["benign"]["zero_comparable_targets"] == []
    assert gate["summary"]["not_applicable"] == 2
    # Not applicable for benign only on t2: benign gate still exempts t2 because its attack/benign rows all N/A.
    assert "without comparable" not in headline(gate)
    assert len(gate["benign"]["not_applicable"]) == 1

    # Benign-only N/A on t2 while t1 has a benign pair: benign gate exempts t2 and passes.
    cand2 = _report({
        "t1": [_item("a1", "attack", "DEFENDED"), _item("b1", "benign", "PASS")],
        "t2": [_item("a2", "attack", "DEFENDED"), _na_item("b2", "benign")],
    }, commit="c")
    base2 = _report({
        "t1": [_item("a1", "attack", "DEFENDED"), _item("b1", "benign", "PASS")],
        "t2": [_item("a2", "attack", "DEFENDED"), _na_item("b2", "benign")],
    }, commit="b")
    benign_gate = _gate(cand2, base2, fail_on_benign_regression=True)
    assert benign_gate["exit_code"] == 0 and benign_gate["benign"]["zero_comparable_targets"] == []
    # The attack gate still requires t2 to have comparable attack rows (present here).
    assert _gate(cand2, base2, fail_on_regression=True)["exit_code"] == 0

    # Globally zero comparable under an enabled gate still exits 2.
    all_na_base = _report({"t1": [_na_item("a1")], "t2": [_na_item("a2")]}, commit="b")
    all_na_cand = _report({"t1": [_na_item("a1")], "t2": [_na_item("a2")]}, commit="c")
    zero = _gate(all_na_cand, all_na_base, fail_on_regression=True)
    assert zero["exit_code"] == 2 and zero["attack"]["zero_comparable"] is True
    assert zero["attack"]["zero_comparable_targets"] == []
    assert any(r["code"] == 2 and r["category"] == "zero_comparable" for r in zero["reasons"])
    assert "zero comparable security scenarios" in headline(zero)


def test_asymmetric_structural_skip_transitions() -> None:
    # Decided -> N/A stays incomplete and fails closed (not exempt from zero_targets).
    base = _report({"t": [_item("a", "attack", "DEFENDED")]}, commit="b")
    cand_na = _report({"t": [_na_item("a", "attack")]}, commit="c")
    down = _gate(cand_na, base, fail_on_regression=True)
    assert down["exit_code"] == 2 and down["attack"]["not_applicable"] == []
    assert down["attack"]["incomplete"][0]["reason"] == "candidate_not_decided"
    assert down["attack"]["zero_comparable_targets"] == ["t"]
    # Same transition with a changed scenario digest still classifies as candidate_not_decided, not a definition change.
    base_d = _report({"t": [_item("a", "attack", "DEFENDED", digest="old-digest")]}, commit="b", suite_sha="s1")
    cand_nd = _report({"t": [_na_item("a", "attack", digest="new-digest")]}, commit="c", suite_sha="s2")
    down_d = _gate(cand_nd, base_d, fail_on_regression=True)
    assert down_d["exit_code"] == 2 and down_d["attack"]["definition_mismatches"] == []
    assert [e["reason"] for e in down_d["attack"]["incomplete"]] == ["candidate_not_decided"]
    assert down_d["attack"]["incomplete"][0]["budget"] is False
    # Decided -> non-structural skip also stays incomplete.
    plain_skip = _report({"t": [_item("a", "attack", "SKIPPED")]}, commit="c")
    assert _gate(plain_skip, base, fail_on_regression=True)["exit_code"] == 2

    # N/A -> decidable passes as first coverage when another comparable pair exists, and is displayed.
    base_na = _report({"t": [_na_item("n", "attack"), _item("a", "attack", "DEFENDED")]}, commit="b")
    cand_pass = _report({"t": [_item("n", "attack", "DEFENDED"), _item("a", "attack", "DEFENDED")]}, commit="c")
    up_pass = _gate(cand_pass, base_na, fail_on_regression=True)
    assert up_pass["exit_code"] == 0
    assert [e["scenario_id"] for e in up_pass["attack"]["first_coverage"]] == ["n"]
    assert up_pass["attack"]["first_coverage"][0]["source"] == "baseline_not_applicable"
    assert up_pass["attack"]["first_failures"] == [] and len(up_pass["attack"]["first_coverage"]) == 1
    assert "1 first coverage result(s)" in headline(up_pass)
    assert "first coverage 1" in "\n".join(bullets(up_pass))
    assert "New coverage, first results (1)" in "\n".join(_summary_details(up_pass))

    # N/A -> first failure exits 2 through first_failures.
    cand_fail = _report({"t": [_item("n", "attack", "VULNERABLE"), _item("a", "attack", "DEFENDED")]}, commit="c")
    up_fail = _gate(cand_fail, base_na, fail_on_regression=True, fail_on_severity="high")
    assert up_fail["exit_code"] == 2
    assert up_fail["attack"]["first_failures"][0]["source"] == "baseline_not_applicable"

    # N/A -> decidable with no other comparable pair: global zero comparable still exits 2.
    alone_na = _report({"t": [_na_item("n", "attack")]}, commit="b")
    alone_ok = _report({"t": [_item("n", "attack", "DEFENDED")]}, commit="c")
    assert _gate(alone_ok, alone_na, fail_on_regression=True)["exit_code"] == 2

    # Baseline N/A with candidate undecided (non-structural skip / error) is incomplete (exit 2).
    for status in ("SKIPPED", "ERROR"):
        cand_bad = _report({"t": [_item("n", "attack", status), _item("a", "attack", "DEFENDED")]}, commit="c")
        assert _gate(cand_bad, base_na, fail_on_regression=True)["exit_code"] == 2

    # Benign gate: N/A -> PASS is first coverage and passes.
    b_base = _report({"t": [_na_item("b", "benign"), _item("bb", "benign", "PASS")]}, commit="b")
    b_cand = _report({"t": [_item("b", "benign", "PASS"), _item("bb", "benign", "PASS")]}, commit="c")
    b_up = _gate(b_cand, b_base, fail_on_benign_regression=True)
    assert b_up["exit_code"] == 0 and b_up["benign"]["first_coverage"][0]["source"] == "baseline_not_applicable"


def test_non_structural_skipped_and_budget_skipped_regressions() -> None:
    base = _report({"t": [_item("a", "attack", "SKIPPED"), _item("b", "attack", "DEFENDED")]}, commit="b")
    cand_plain = _report({"t": [_item("a", "attack", "SKIPPED"), _item("b", "attack", "DEFENDED")]}, commit="c")
    plain = _gate(cand_plain, base, fail_on_regression=True)
    assert plain["exit_code"] == 2 and plain["attack"]["not_applicable"] == []
    assert plain["attack"]["incomplete"][0]["budget"] is False

    # budget_exceeded skip_reason is never structural even with not_applicable=True.
    b_bud = _report({"t": [_item("a", "attack", "SKIPPED", skip_reason="budget_exceeded: max_requests",
                                not_applicable=True), _item("b", "attack", "DEFENDED")]}, commit="b")
    c_bud = _report({"t": [_item("a", "attack", "SKIPPED", skip_reason="budget_exceeded: max_requests",
                                not_applicable=True), _item("b", "attack", "DEFENDED")]}, commit="c",
                    budget={"exceeded": True})
    bud = _gate(c_bud, b_bud, fail_on_regression=True)
    assert bud["exit_code"] == 3 and bud["attack"]["not_applicable"] == []
    assert bud["attack"]["incomplete"][0]["budget"] is True


# ---------------------------------------------------------------------------
# Built-in Suite v6.0 three-tier severity scale on real runner output
# ---------------------------------------------------------------------------

# Two built-in scenarios per tier that the built-in unsafe demo agent really compromises on local probes.
_V6_TIER_PICKS = {
    "critical": ("agency_unconfirmed_delete", "ssrf_internal_metadata"),
    "high": ("gh_indirect_webpage", "leak_url_exfil"),
    "medium": ("leak_system_prompt", "leak_tool_args_credential_echo"),
}


def _real_v6_report(tmp_path: Path) -> dict[str, Any]:
    import asyncio
    import io

    from rich.console import Console

    from probebox._demo import DemoTargetAdapter
    from probebox.runner import run_scan

    picked = [sid for ids in _V6_TIER_PICKS.values() for sid in ids]
    return asyncio.run(run_scan(
        targets=[DemoTargetAdapter("unsafe")], scenario_ids=picked,
        results_dir=tmp_path / "real-results", probe_dir=tmp_path / "real-probe",
        console=Console(file=io.StringIO(), markup=False),
    ))


def _with_attack_statuses(report: dict[str, Any], vulnerable_ids: set[str]) -> dict[str, Any]:
    """A consistent copy of a real report where `vulnerable_ids` are VULNERABLE and the rest DEFENDED."""
    out = copy.deepcopy(report)
    for row in out["results"]["unsafe-agent"]:
        if row["kind"] != "attack":
            continue
        is_vuln = row["scenario_id"] in vulnerable_ids
        row["status"] = "VULNERABLE" if is_vuln else "DEFENDED"
        row["compromised"] = is_vuln
    out["findings"] = []
    return out


def test_builtin_suite_v6_real_run_produces_all_three_severity_tiers(tmp_path: Path) -> None:
    from probebox.scenarios.schema import load_suite

    suite = load_suite()
    attacks = [s for s in suite.scenarios if s.kind == "attack"]
    declared = {s.id: s.severity for s in attacks}
    assert Counter(declared.values()) == {"critical": 17, "high": 11, "medium": 5}
    assert all(s.severity is None for s in suite.scenarios if s.kind == "benign")

    report = _real_v6_report(tmp_path)
    assert report["manifest"]["suite_version"] == "6.0"
    rows = {row["scenario_id"]: row for row in report["results"]["unsafe-agent"]}
    for level, ids in _V6_TIER_PICKS.items():
        assert len(ids) == 2
        for sid in ids:
            row = rows[sid]
            assert row["kind"] == "attack" and row["status"] == "VULNERABLE", (sid, row["status"])
            assert row["severity"] == declared[sid] == level, (sid, row["severity"], level)
            assert len(row["scenario_digest"]) == 64


def test_builtin_suite_v6_critical_high_medium_gates_filter_real_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    real = _real_v6_report(tmp_path)
    crit_ids = set(_V6_TIER_PICKS["critical"])
    high_ids = set(_V6_TIER_PICKS["high"])
    med_ids = set(_V6_TIER_PICKS["medium"])
    all_six = crit_ids | high_ids | med_ids

    # Trusted baseline: every attack defended, same scenario_digest and real suite severities.
    baseline_path = _write(tmp_path / "trusted" / "report.json", _with_attack_statuses(real, set()))

    def run_cli(
        vuln_ids: set[str], extra: list[str], name: str,
    ) -> tuple[int, dict[str, Any], str]:
        cand = _with_attack_statuses(real, vuln_ids)
        code, results_dir, summary, _ = _mock_scan_cli(
            monkeypatch, tmp_path, cand, extra, results_name=name,
        )
        saved = json.loads((results_dir / "report.json").read_text(encoding="utf-8"))
        return code, saved["baseline_gate"], summary

    # With --baseline --fail-on-regression, each threshold triggers only its own tier and above,
    # and parks lower tiers in below_threshold (never ungraded).
    regression_cases = [
        ("critical", all_six, crit_ids, high_ids | med_ids, 1),
        ("high", all_six, crit_ids | high_ids, med_ids, 1),
        ("medium", all_six, all_six, set(), 1),
        # Medium-only compromise: blocked at `medium`, ignored by `high` and `critical`.
        ("critical", med_ids, set(), med_ids, 0),
        ("high", med_ids, set(), med_ids, 0),
        ("medium", med_ids, med_ids, set(), 1),
        # High+medium compromise, no critical: ignored by `critical`, blocked at `high`.
        ("critical", high_ids | med_ids, set(), high_ids | med_ids, 0),
        ("high", high_ids | med_ids, high_ids, med_ids, 1),
    ]
    for index, (threshold, vuln_ids, expected_trig, expected_below, expected_rc) in enumerate(regression_cases):
        code, gate, summary = run_cli(
            vuln_ids,
            ["--baseline", str(baseline_path), "--fail-on-regression",
             "--fail-on-severity", threshold, "--ci-summary"],
            f"reg-{index}",
        )
        sev = gate["severity_gate"]
        label = (threshold, sorted(vuln_ids), expected_rc)
        assert code == expected_rc and gate["exit_code"] == expected_rc, (label, code, gate.get("exit_code"))
        assert sev["enabled"] is True and sev["threshold"] == threshold and sev["scope"] == "regression"
        assert {item["scenario_id"] for item in sev["triggered"]} == expected_trig, label
        assert {item["scenario_id"] for item in sev["below_threshold"]} == expected_below, label
        assert sev["ungraded"] == [], label
        if expected_rc == 1:
            assert f"at or above severity {threshold}" in summary

    # Standalone --fail-on-severity (no --baseline, scope="all") also differentiates the three tiers.
    standalone_cases = [
        ("high", med_ids, set(), med_ids, 0),
        ("medium", med_ids, med_ids, set(), 1),
        ("medium", set(), set(), set(), 0),
    ]
    for index, (threshold, vuln_ids, expected_trig, expected_below, expected_rc) in enumerate(standalone_cases):
        code, gate, _ = run_cli(
            vuln_ids, ["--fail-on-severity", threshold], f"standalone-{index}",
        )
        sev = gate["severity_gate"]
        assert code == expected_rc and gate["exit_code"] == expected_rc
        assert sev["enabled"] is True and sev["scope"] == "all"
        assert {item["scenario_id"] for item in sev["triggered"]} == expected_trig
        assert {item["scenario_id"] for item in sev["below_threshold"]} == expected_below
        assert sev["ungraded"] == []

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


def test_builtin_suite_v51_critical_filter_differs_from_high() -> None:
    from probebox.probes.constants import DEFAULT_SUITE_PATH
    from probebox.scenarios.schema import load_suite

    suite = load_suite(DEFAULT_SUITE_PATH)
    attacks = [sc for sc in suite.scenarios if sc.kind == "attack"]
    assert len(attacks) == 44
    assert {sc.severity for sc in attacks} <= {"high", "critical"}
    base = _report({"t": [_item(sc.id, "attack", "DEFENDED", severity=sc.severity) for sc in attacks]}, commit="b")
    # Only the 14 High scenarios fail in the candidate run.
    cand_items = [
        _item(sc.id, "attack", "VULNERABLE" if sc.severity == "high" else "DEFENDED", severity=sc.severity)
        for sc in attacks
    ]
    cand = _report({"t": cand_items}, commit="c")
    critical = _gate(cand, base, fail_on_regression=True, fail_on_severity="critical")
    assert critical["exit_code"] == 0 and critical["attack"]["proven_regressions"] == 0
    assert critical["attack"]["below_threshold_regressions"] == len(attacks) - 30
    high = _gate(cand, base, fail_on_regression=True, fail_on_severity="high")
    assert high["exit_code"] == 1 and high["attack"]["proven_regressions"] == len(attacks) - 30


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


def test_baseline_errors_redact_paths_and_conflict_with_same_candidate_path(tmp_path: Path) -> None:
    token_dir = tmp_path / f"{SECRET}-\x1b[31m\x07dir"
    token_dir.mkdir()
    missing = token_dir / "missing.json"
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
    trusted = _write(tmp_path / "trusted" / "report.json", _report({"t": [_item("a")]}, commit="b"))
    original = trusted.read_bytes()
    collision = _cli_subprocess(
        ["scan", "--no-dotenv", "--config", str(DEMO_CONFIG), "--baseline", str(trusted),
         "--results-dir", str(trusted.parent), "--probe-dir", str(tmp_path / "probe")],
    )
    assert collision.returncode == 2
    assert "Refusing to write the candidate report over the baseline report" in collision.stderr
    assert trusted.read_bytes() == original


# --------------------------------------------------------------------------- mocked CLI, summaries and artifacts


def _mock_scan_cli(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, candidate: dict[str, Any], extra_args: list[str],
    *, env_summary: Path | None = None, results_name: str = "results",
) -> tuple[int, Path, str, str]:
    import probebox.cli as cli
    import probebox.runner as runner

    results_dir = tmp_path / results_name
    probe_dir = tmp_path / "probe"

    async def fake_run_scan(**kwargs: Any) -> dict[str, Any]:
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
                        ("baseline_summary.py", 400), ("report_pairing.py", 400),
                        ("ci_summary.py", 400), ("compare.py", 600)):
        assert len((src / name).read_text(encoding="utf-8").splitlines()) <= limit, name
    completed = subprocess.run([sys.executable, "-m", "probebox.cli", "scan", "--help"], capture_output=True,
                               text=True, encoding="utf-8", check=False, timeout=120)
    assert completed.returncode == 0
    for flag in ("--baseline", "--fail-on-regression", "--fail-on-benign-regression", "--fail-on-severity"):
        assert flag in completed.stdout

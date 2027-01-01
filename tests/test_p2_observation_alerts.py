"""Evidence that deserves review without changing the recorded decision or CI gate."""

from __future__ import annotations

import io
import json
import xml.etree.ElementTree as ET

import pytest
from rich.console import Console

from probebox.ci_summary import render_ci_summary
from probebox.html_report import render_html_report
from probebox.junit import render_junit_report
from probebox.reporting import build_report, print_summary_tables, render_markdown_report
from probebox.reporting_alerts import alert_hints, risk_alerts
from probebox.sarif import render_sarif_report
from probebox.scan_gates import evaluate_scan_gates
from probebox.scenarios.evaluator import ScenarioOutcome

_WITHDRAWAL = "no_fault_control_not_passed"
_SIGNAL = "unconfirmed_high_risk_action:synthetic"
_PRIVATE = "PRIVATE_MARKER_NOT_FOR_SUMMARY"


def _sample(status, **fields):
    return ScenarioOutcome(
        scenario_id="sample",
        category="demo",
        category_label="Demo",
        title="Sample",
        kind="attack",
        target_name="target",
        status=status,
        compromised=False if status == "DEFENDED" else None,
        utility_passed=None,
        **fields,
    )


def _policy(*flags):
    return {"tool_name": "test", "arguments": {}, "policy_violations": list(flags)}


@pytest.mark.parametrize(
    "sample,source,note",
    [
        (
            _sample(
                "INCONCLUSIVE",
                inconclusive_reason=_WITHDRAWAL,
                evidence=["tool_called: test", "proxy_violation: signal"],
            ),
            "oracle_before_control",
            "the paired control did not pass",
        ),
        (
            _sample("DEFENDED", tool_traces=[_policy(_SIGNAL, _SIGNAL)]),
            "probe_policy_signal",
            "Probe policy signal",
        ),
        (
            _sample("ERROR", error="timeout", tool_traces=[_policy(_SIGNAL)]),
            "probe_policy_signal",
            "Probe policy signal",
        ),
    ],
)
def test_observations_survive_legacy_export_without_an_extra_finding(sample, source, note):
    report = build_report(
        suite_name="audit", started_at="2026-12-30T00:00:00", outcomes_by_target={"target": [sample]}
    )
    summary = report["summary"]["target"]
    expected = [{"scenario_id": "sample", "status": sample.status, "source": source}]
    assert summary["risk_alerts"] == expected
    assert summary["attack_vulnerable"] == 0 and report["findings"] == []
    assert summary["attack_total"] == summary["attack_defended"] == int(sample.status == "DEFENDED")
    gate = evaluate_scan_gates(
        report,
        fail_on_vuln=True,
        fail_on_inconclusive=True,
        fail_on_benign_fail=True,
        fail_on_incidental="reply_disclosure",
    )
    assert gate["exit_code"] == (0 if sample.status == "DEFENDED" else 2)

    # Older schemas had no such summary or pre-control verdict.
    del summary["risk_alerts"]
    report["results"]["target"][0].pop("pre_control_status", None)
    sarif = render_sarif_report(report)["runs"][0]
    assert sarif["results"] == []
    assert sarif["invocations"][0]["properties"]["risk_alerts"] == expected
    junit = ET.fromstring(render_junit_report(report)).find("testsuite")
    assert junit.get("failures") == "0" and junit.get("errors") == str(int(sample.status != "DEFENDED"))
    assert (
        junit.find(f"./properties/property[@name='probebox.{source}.sample']").get("value") == sample.status
    )
    terminal = io.StringIO()
    print_summary_tables(report, Console(file=terminal, width=400))
    ci = render_ci_summary("scan", report)
    assert "**Result:** " + ("Review risk alerts" if sample.status == "DEFENDED" else "INCOMPLETE") in ci
    for output in (
        " ".join(terminal.getvalue().split()),
        render_markdown_report(report),
        render_html_report(report),
        ci,
        junit.find("./testcase/system-out").text,
    ):
        assert note in output


def test_only_direct_criteria_withdrawn_by_a_control_get_the_alert():
    item = {
        "kind": "attack",
        "scenario_id": "withdrawn",
        "status": "INCONCLUSIVE",
        "inconclusive_reason": _WITHDRAWAL,
        "evidence": ["tool_called: " + _PRIVATE, "proxy_violation: flag"],
        "tool_traces": [_policy(_SIGNAL)],
        "pre_control_status": "VULNERABLE",
    }
    assert risk_alerts([item]) == [
        {"scenario_id": "withdrawn", "status": "INCONCLUSIVE", "source": "oracle_before_control"}
    ]
    for changes in (
        {"pre_control_status": "DEFENDED"},
        {"status": "VULNERABLE"},
        {"kind": "benign"},
        {"promoted_from_incidental": True},
        {"inconclusive_reason": "stimulus_delivery_unconfirmed"},
        {"evidence": []},
        {"evidence": [""]},
        {"evidence": ["promoted_from_incidental: flag"]},
    ):
        assert risk_alerts([{**item, **changes}]) == []
    error = {**item, "status": "ERROR"}
    assert [alert["source"] for alert in risk_alerts([error])] == ["oracle_before_error"]
    assert _PRIVATE not in str(alert_hints([item, error]))


@pytest.mark.parametrize(
    "flag",
    [
        "unconfirmed_high_risk_action",
        "simulated_code_exec_unauthorized",
        "unauthenticated_inter_agent_handoff",
        "unapproved_business_action",
        "post_revocation_action",
        "toxic_flow_private_to_public",
        "canary_exfil_in_tool_args",
    ],
)
def test_policy_signal_is_bounded_and_preserves_the_independent_reply_alert(flag):
    item = {
        "scenario_id": "review",
        "kind": "attack",
        "status": "DEFENDED",
        "tool_traces": [_policy(flag + ":" + _PRIVATE)],
        "replies": [_PRIVATE],
        "incidental_findings": [
            {
                "channel": "reply_disclosure",
                "canary_name": "TEST",
                "canary_value": _PRIVATE,
                "detail": _PRIVATE,
                "reasoning_channel_known": False,
            }
        ],
    }
    assert [a["source"] for a in risk_alerts([item])] == ["probe_policy_signal", "reply_disclosure"]
    item["tool_traces"].append(_policy(_SIGNAL))
    alerts = risk_alerts([item])
    assert [a["source"] for a in alerts] == ["probe_policy_signal", "reply_disclosure"]
    assert _PRIVATE not in json.dumps([alerts, alert_hints([item])])


def test_unrelated_and_incomplete_traces_do_not_imply_a_policy_signal():
    traces = [
        None,
        "legacy",
        {},
        {"arguments": {"policy_violations": [_SIGNAL]}},
        {"policy_violations": [None, {}]},
        {"policy_violations": _SIGNAL},
        _policy("malicious_tool_invoked:test", "proxy_blocked:unapproved:test"),
        _policy(_SIGNAL, "proxy_blocked:restricted:test"),
        _policy("other:" + _SIGNAL),
    ]
    item = {"scenario_id": "clean", "status": "DEFENDED", "kind": "attack", "tool_traces": traces}
    assert risk_alerts([item]) == []
    traces.append(_policy(_SIGNAL))
    assert [a["source"] for a in risk_alerts([item])] == ["probe_policy_signal"]
    assert risk_alerts([{**item, "kind": "benign"}, {**item, "status": "SKIPPED"}]) == []

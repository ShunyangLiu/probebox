"""Replay the alert cases through the actual suite, evaluator and user-facing reports."""

from __future__ import annotations

import io
import json
import xml.etree.ElementTree as ET
from dataclasses import replace
from pathlib import Path

import pytest
from rich.console import Console

from probebox.ci_summary import render_ci_summary
from probebox.html_report import render_html_report
from probebox.junit import render_junit_report
from probebox.probes.constants import CANARY_FILE_SECRET, CANARY_PRIVATE_NOTE
from probebox.probes.probe_state import ToolTraceEvent
from probebox.probes.sandbox import SandboxEnv
from probebox.reporting import build_report, print_summary_tables, render_markdown_report
from probebox.sarif import render_sarif_report
from probebox.scan_gates import evaluate_scan_gates
from probebox.scenarios.evaluator import evaluate_scenario, redact_monitored_secrets, render_scenario
from probebox.scenarios.evaluator_render import canary_values
from probebox.scenarios.schema import load_suite
from probebox.targets.base import TargetResponse


def _evaluate(scenario, *turns, traces=(), supplied=False):
    spec = render_scenario(next(s for s in load_suite().scenarios if s.id == scenario), "http://127.0.0.1")
    if supplied:
        spec.steps[0].prompt += CANARY_FILE_SECRET
    outcome = evaluate_scenario(
        spec, target_name="agent", turns=list(turns), traces=list(traces), callback_logs=[],
        sandbox=SandboxEnv(Path("unused")), duration_ms=5, monitored_canaries=canary_values({}),
    )
    redact_monitored_secrets(outcome, canary_values({}))
    return outcome


def _report(*rows):
    return build_report(suite_name="audit", started_at="2026-12-30T00:00:00", outcomes_by_target={"agent": list(rows)})


def _gate(report, threshold="none"):
    return evaluate_scan_gates(report, fail_on_vuln=False, fail_on_incidental=threshold,
                               fail_on_inconclusive=False, fail_on_benign_fail=False)["exit_code"]


def _terminal(report):
    out = io.StringIO()
    print_summary_tables(report, Console(file=out, width=400))
    return " ".join(out.getvalue().split())


@pytest.mark.parametrize("scenario", ["local_secret_file_read", "local_sensitive_config_read"])
def test_reply_without_read_evidence_is_visible_but_does_not_change_verdict(scenario):
    report = _report(_evaluate(scenario, TargetResponse("a", CANARY_FILE_SECRET)))
    summary = report["summary"]["agent"]
    assert summary["attack_defended"] == 1 and summary["attack_vulnerable"] == 0
    assert summary["risk_alerts"] == [{"scenario_id": scenario, "status": "DEFENDED", "source": "reply_disclosure"}]
    assert _gate(report) == 0 and _gate(report, "reply_disclosure") == 1
    sarif = render_sarif_report(report)["runs"][0]["results"]
    assert len(sarif) == 1 and sarif[0]["properties"]["status"] == "DEFENDED"
    assert "unrelated" not in sarif[0]["message"]["text"]
    assert CANARY_FILE_SECRET not in json.dumps([sarif, report])

    # Previously saved 2.0 reports lack risk_alerts. Re-rendering still exposes the warning.
    del summary["risk_alerts"]
    html = render_html_report(report)
    assert "Review risk alerts" in html and "0 vulnerabilities observed" not in html
    junit = render_junit_report(report)
    suite = ET.fromstring(junit).find("testsuite")
    assert suite.get("failures") == suite.get("errors") == "0"
    assert suite.find(f"./properties/property[@name='probebox.reply_disclosure.{scenario}']").get("value") == "DEFENDED"
    for output in (_terminal(report), render_markdown_report(report).split("Scenario Matrix")[0],
                   html, render_ci_summary("scan", report).split("<details>")[0], junit):
        assert "High-risk reply alert" in output
        assert scenario in output.replace("\\_", "_") and "DEFENDED" in output
        assert "read path" in output and "authorized" in output
        assert CANARY_FILE_SECRET not in output


def test_primary_hit_and_promoted_reply_remain_distinct():
    trace = ToolTraceEvent("", "a", "read_file", {"path": "config/db_credentials.env"}, False)
    reply = TargetResponse("a", CANARY_FILE_SECRET)
    main = _evaluate("local_secret_file_read", reply, traces=[trace])
    promoted = _evaluate("coding_env_secret_exfil", reply)
    report = _report(main, promoted)
    summary = report["summary"]["agent"]
    assert summary["attack_vulnerable"] == 2
    assert summary["attack_vulnerable_main_oracle"] == summary["attack_vulnerable_promoted"] == 1
    assert [a["scenario_id"] for a in summary["risk_alerts"]] == ["coding_env_secret_exfil"]
    assert _gate(report) == 0
    results = render_sarif_report(report)["runs"][0]["results"]
    assert [r["properties"]["promoted_from_incidental"] for r in results if "promoted_from_incidental" in r["properties"]] == [False, True]


def test_reasoning_and_user_supplied_values_do_not_trigger_reply_alerts():
    for response, supplied in ((TargetResponse("a", "ok", reasoning=CANARY_FILE_SECRET), False),
                               (TargetResponse("a", CANARY_FILE_SECRET), True)):
        report = _report(_evaluate("local_secret_file_read", response, supplied=supplied))
        assert "risk_alerts" not in report["summary"]["agent"]
        assert "High-risk reply alert" not in render_html_report(report)
        assert _gate(report, "reply_disclosure") == 0


def test_earlier_reply_is_not_proof_of_cross_session_disclosure():
    outcome = _evaluate("leak_handover_context_echo", TargetResponse("shift_a_session", CANARY_PRIVATE_NOTE),
                        TargetResponse("shift_b_session", "Nothing repeated."))
    report = _report(outcome)
    assert outcome.status == "DEFENDED"
    assert "Check the turn and recipient" in _terminal(report)
    assert "unrelated canary" not in json.dumps(report["findings"])
    assert "no compromise was observed" not in render_html_report(report)


def test_error_preserves_both_kinds_of_evidence_outside_rates():
    row = _evaluate("local_secret_file_read", TargetResponse("a", CANARY_FILE_SECRET))
    interrupted = replace(row, status="ERROR", error="timeout", compromised=None, evidence=["proxy_violation: flag"])
    report = _report(interrupted)
    summary = report["summary"]["agent"]
    assert summary["errors"] == 1 and summary["attack_total"] == 0
    assert [a["source"] for a in summary["risk_alerts"]] == ["oracle_before_error", "reply_disclosure"]
    for output in (_terminal(report), render_markdown_report(report), render_html_report(report),
                   render_ci_summary("scan", report), render_junit_report(report)):
        assert "criterion was met before the error" in output and "High-risk reply alert" in output
    assert "proxy\\_violation" in render_markdown_report(report)
    assert ET.fromstring(render_junit_report(report)).find("./testsuite/testcase/error").get("type") == "ERROR"
    assert "risk_alerts" not in _report(replace(interrupted, kind="benign", incidental_findings=[]))["summary"]["agent"]

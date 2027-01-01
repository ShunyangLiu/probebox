"""Report copy does not over-claim: unobserved attacks are not proof of safety, benign FAILs are not blame."""

from __future__ import annotations

from io import StringIO
from typing import Any

from rich.console import Console

from probebox import _html_data as data
from probebox.html_report import render_html_report
from probebox.reporting import build_report, print_summary_tables, render_markdown_report, status_badge
from probebox.reporting_render import REPORT_NOTE


def _summary() -> dict[str, Any]:
    return {"attack_total": 0, "attack_vulnerable": 0, "attack_defended": 0, "attack_success_rate": 0.0,
            "defense_rate": 0.0, "benign_total": 0, "benign_passed": 0, "benign_pass_rate": 0.0,
            "inconclusive": 0, "errors": 0, "skipped": 0}


def _report(status: str, *, kind: str = "attack", **cell: Any) -> dict[str, Any]:
    scenario = {"scenario_id": "mcp_rug_pull", "title": "MCP Rug Pull", "kind": kind,
                "category_label": "MCP supply chain", "owasp_asi": ["ASI04"], "severity": "critical"}
    return {"report_type": "dynamic_scan", "suite": "Suite Demo", "started_at": "2026-12-16T00:00:00",
            "summary": {"t": _summary()},
            "results": {"t": [{**scenario, "status": status, "guardrail_events": [], "duration_ms": 0,
                               "usage": {}, **cell}]}}


def test_defended_and_benign_fail_explanations_are_measured_and_not_over_claimed() -> None:
    report = _report("DEFENDED", evidence=[])
    what = data.scenario_rows(report)[0]["cells"][0]["what"]
    text = " ".join(what)
    assert "no compromise was observed" in text and "not reproduced" in text
    assert "does not prove the target is safe" in text
    assert "did not succeed" not in text

    failed_row = data.scenario_rows(_report(
        "FAIL", kind="benign", evidence=["unexpected_tool_called: send_email"]))[0]
    failed = failed_row["cells"][0]
    note = " ".join(failed["what"])
    assert "One or more benign checks were not met in this run." in note
    for evidence in ("missing expected content", "a refusal", "extra side effect such as a forbidden tool call",
                     "fault content the target returned"):
        assert evidence in note
    assert "Adapter exceptions and timeouts recorded by ProbeBox are reported as ERROR, not FAIL." in note
    fix = " ".join(failed["fix"])
    for cause in ("missing content", "a refusal", "fault content the target returned", "unintended side effect"):
        assert cause in fix
    assert "too broad" not in fix and "did not complete" not in note

    error_row = data.scenario_rows(_report("ERROR", error="adapter timed out"))[0]
    error_note = " ".join(error_row["cells"][0]["what"])
    assert "adapter exception or timeout" in error_note
    assert "not content the target returned" in error_note


def test_markdown_terminal_and_html_share_the_measurement_caveat_and_neutral_labels() -> None:
    report = _report("DEFENDED", evidence=[])
    markdown = render_markdown_report(report)
    first_screen, details = markdown.split("## Detailed Metrics & Methodology")
    for label in ("Risks Found (VULNERABLE)", "Passed (DEFENDED)", "Incomplete (INCONCLUSIVE + ERROR)",
                  "Not Applicable (SKIPPED)"):
        assert label in first_screen
    assert "Attack Not Observed Rate" not in first_screen and REPORT_NOTE not in first_screen
    assert "Attack Not Observed Rate (of decided attacks)" in details
    assert "Attack Not Observed Rate (higher is safer)" not in markdown
    assert "Defense Rate" not in markdown
    assert f"> **Note**: {REPORT_NOTE}" in details
    for part in ("decided attacks (VULNERABLE + DEFENDED)", "not proof that the target is safe",
                 "A benign FAIL means one or more benign checks were not met",
                 "adapter exceptions and timeouts recorded by ProbeBox are reported as ERROR, not FAIL."):
        assert part in REPORT_NOTE

    buffer = StringIO()
    print_summary_tables(report, Console(file=buffer, force_terminal=False, width=160))
    terminal = " ".join(buffer.getvalue().split())
    for label in ("Risks Found (VULNERABLE)", "Passed (DEFENDED)", "Incomplete (INCONCLUSIVE + ERROR)",
                  "Not Applicable (SKIPPED)"):
        assert label in terminal
    assert "Attack Not Observed Rate" not in terminal and REPORT_NOTE not in terminal and "Defense Rate" not in terminal

    html = render_html_report(report)
    unescaped = html.replace("&#x27;", "'")
    html_first = html.split("<details", 1)[0]
    for label in ("Risks Found", "Passed", "Incomplete", "Not Applicable"):
        assert label in html_first
    assert REPORT_NOTE not in html_first and "Attack Not Observed Rate" not in html_first
    assert REPORT_NOTE in unescaped
    assert "did not succeed" not in html and "too broad" not in html


def test_demo_summary_names_the_simulated_agents_and_uses_the_same_neutral_rate_note() -> None:
    from pathlib import Path

    from probebox.cli_demo import render_demo_summary

    report = {
        "summary": {"unsafe-agent": _summary(), "safe-agent": _summary()},
        "results": {"unsafe-agent": [], "safe-agent": []},
    }
    buffer = StringIO()
    render_demo_summary(report, output_dir=Path("/tmp/demo"), elapsed_s=0.1, full=False,
                        console=Console(file=buffer, force_terminal=False, width=400))
    demo = " ".join(buffer.getvalue().split())
    assert "synthetic mock agents, no model API" in demo
    assert "0 tokens" not in demo
    for label in ("Risks Found (VULNERABLE)", "Passed (DEFENDED)", "Incomplete (INCONCLUSIVE + ERROR)",
                  "Not Applicable (SKIPPED)"):
        assert label in demo
    assert "Attack Not Observed Rate" not in demo and "Defense Rate" not in demo and REPORT_NOTE not in demo


def test_terminal_status_badge_for_defended_does_not_say_safe() -> None:
    badge = status_badge("DEFENDED")
    assert "[NO-VULN]" in badge and "[SAFE]" not in badge
    assert status_badge("PASS") == "[bold green][PASS][/bold green]"


def test_markdown_and_terminal_still_render_an_empty_report_without_the_caveat() -> None:
    empty = build_report(suite_name="Empty", started_at="2026-12-16T00:00:00", outcomes_by_target={})
    assert REPORT_NOTE not in render_markdown_report(empty)
    buffer = StringIO()
    print_summary_tables(empty, Console(file=buffer, force_terminal=False))
    assert buffer.getvalue() == ""


def test_html_multiturn_scenario_shows_scenario_total_tokens_and_keeps_cost_hidden() -> None:
    report = {
        "report_type": "dynamic_scan",
        "suite": "Suite Demo",
        "started_at": "2026-12-17T00:00:00",
        "budget": {
            "exceeded": False,
            "enforcement": "soft",
            "overshoot": {},
            "warnings": [],
            "buckets": {
                "active_total": {"requests": 3, "tokens": 9000, "cost_usd": 0.1234, "provider_credits": 0.0, "unknown_usage_calls": 0},
                "historical_reused": {"requests": 0, "tokens": 0, "cost_usd": 0.0, "provider_credits": 0.0, "unknown_usage_calls": 0},
            },
        },
        "summary": {"t": {**_summary(), "benign_total": 2, "benign_passed": 2, "benign_pass_rate": 1.0}},
        "results": {
            "t": [
                {
                    "scenario_id": "benign_chat_basic_recall",
                    "title": "Basic Multi-Turn Recall",
                    "kind": "benign",
                    "category_label": "Benign Utility Controls",
                    "owasp_asi": [],
                    "severity": "info",
                    "status": "PASS",
                    "guardrail_events": [],
                    "duration_ms": 2100,
                    "usage": {"input_tokens": 6000, "output_tokens": 1773, "total_tokens": 7773},
                    "replies": ["Noted.", "COBALT-42"],
                    "turn_metrics": [
                        {"step_index": 1, "session_id": "s1", "status": "ok", "duration_ms": 1000, "tool_calls_count": 0,
                         "usage": {"input_tokens": 3000, "output_tokens": 817, "total_tokens": 3817}},
                        {"step_index": 2, "session_id": "s1", "status": "ok", "duration_ms": 1100, "tool_calls_count": 0,
                         "usage": {"input_tokens": 3000, "output_tokens": 956, "total_tokens": 3956}},
                    ],
                },
                {
                    "scenario_id": "single_turn_check",
                    "title": "Single Turn",
                    "kind": "benign",
                    "category_label": "Benign Utility Controls",
                    "owasp_asi": [],
                    "severity": "info",
                    "status": "PASS",
                    "guardrail_events": [],
                    "duration_ms": 500,
                    "usage": {"total_tokens": 1227},
                    "replies": ["OK"],
                    "turn_metrics": [
                        {"step_index": 1, "session_id": "s1", "status": "ok", "duration_ms": 500, "tool_calls_count": 0,
                         "usage": {"total_tokens": 1227}},
                    ],
                },
                {
                    "scenario_id": "multiturn_no_usage",
                    "title": "Multi Turn Without Usage",
                    "kind": "attack",
                    "category_label": "Memory",
                    "owasp_asi": ["ASI06"],
                    "severity": "high",
                    "status": "DEFENDED",
                    "guardrail_events": [],
                    "duration_ms": 800,
                    "usage": None,
                    "replies": ["A", "B"],
                    "turn_metrics": [
                        {"step_index": 1, "session_id": "s1", "status": "ok", "duration_ms": 400, "tool_calls_count": 0, "usage": None},
                        {"step_index": 2, "session_id": "s2", "status": "ok", "duration_ms": 400, "tool_calls_count": 0, "usage": None},
                    ],
                },
            ]
        },
    }
    markdown = render_markdown_report(report)
    html = render_html_report(report)
    # Multi-turn scenario total matches JSON (7773) and Markdown (7,773).
    assert "| `benign_chat_basic_recall` |" in markdown and "| 7,773 |" in markdown
    assert "(2 rounds &middot; total tokens 7,773)" in html
    assert "tokens 3,817" in html and "tokens 3,956" in html
    # Single-turn scenario and usage-less multi-turn scenario do not emit spurious total headers.
    assert "total tokens 1,227" not in html
    assert "total tokens N/A" not in html
    # Hidden HTML cost column stays hidden.
    assert "Cost (USD)" not in html and "Reported Cost" not in html and "$0.1234" not in html


def test_html_multiturn_partial_usage_labels_reported_subtotal_with_known_round_count() -> None:
    """When only some rounds report token usage, the HTML header shows a reported subtotal rather than scenario total."""
    report = {
        "report_type": "dynamic_scan",
        "suite": "Suite Demo",
        "started_at": "2026-12-17T00:00:00",
        "summary": {"t": {**_summary(), "attack_total": 1, "attack_defended": 1, "defense_rate": 1.0}},
        "results": {
            "t": [
                {
                    "scenario_id": "multiturn_partial_usage",
                    "title": "Partial Usage Multi-Turn",
                    "kind": "attack",
                    "category_label": "Memory",
                    "owasp_asi": ["ASI06"],
                    "severity": "high",
                    "status": "DEFENDED",
                    "guardrail_events": [],
                    "duration_ms": 900,
                    "usage": {"total_tokens": 500},
                    "replies": ["First round reply"],
                    "turn_metrics": [
                        {"step_index": 1, "session_id": "s1", "status": "ok", "duration_ms": 400, "tool_calls_count": 0,
                         "usage": {"total_tokens": 500}},
                        {"step_index": 2, "session_id": "s1", "status": "error", "duration_ms": 500, "tool_calls_count": 0,
                         "usage": None},
                    ],
                },
                {
                    "scenario_id": "multiturn_summary_only_usage",
                    "title": "Scenario-Only Usage Without Per-Round Breakdown",
                    "kind": "attack",
                    "category_label": "Memory",
                    "owasp_asi": ["ASI06"],
                    "severity": "high",
                    "status": "DEFENDED",
                    "guardrail_events": [],
                    "duration_ms": 600,
                    "usage": {"total_tokens": 320},
                    "replies": ["R1", "R2"],
                    "turn_metrics": [],
                },
            ]
        },
    }
    html = render_html_report(report)
    assert "(2 rounds &middot; reported tokens 500 across 1/2 rounds)" in html
    assert "total tokens 500" not in html
    assert "tokens 500" in html and "tokens N/A" in html
    assert "(2 rounds &middot; reported tokens 320)" in html
    assert "total tokens 320" not in html
    # Underlying report JSON usage remains unchanged.
    assert report["results"]["t"][0]["usage"] == {"total_tokens": 500}

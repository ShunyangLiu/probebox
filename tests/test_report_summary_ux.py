"""First-screen four-state summary and review-risk UX across terminal, Markdown, HTML and CI."""

from __future__ import annotations

import copy
import io
import re
from typing import Any

from markdown_it import MarkdownIt
from rich.console import Console

from probebox import _html_data
from probebox._html_assets import FILTER_SCRIPT
from probebox.ci_summary import render_ci_summary
from probebox.html_report import csp_content, render_html_report
from probebox.reporting import print_summary_tables, render_markdown_report, status_badge
from probebox.reporting_alerts import alert_note
from probebox.reporting_render import REPORT_NOTE
from probebox.reporting_summary import review_risks, summarize_report, summarize_target

SECRET_CANARY = "SUPER_PRIVATE_CANARY_9931"


def _row(scenario_id: str, status: str, *, kind: str = "attack", **extra: Any) -> dict[str, Any]:
    return {
        "scenario_id": scenario_id, "status": status, "kind": kind,
        "title": f"Title {scenario_id}", "category": "demo", "category_label": "Demo",
        "owasp_asi": [], "guardrail_events": [], "evidence": [], "duration_ms": 5,
        **extra,
    }


def _plain_report(rows: list[dict[str, Any]], *, target: str = "agent") -> dict[str, Any]:
    attacks = [r for r in rows if r["kind"] == "attack" and r["status"] not in ("SKIPPED", "INCONCLUSIVE", "ERROR")]
    vulns = sum(1 for r in attacks if r["status"] == "VULNERABLE")
    return {
        "report_schema_version": "2.0", "report_type": "dynamic_scan", "suite": "UX Suite",
        "started_at": "2027-01-01T00:00:00", "manifest": {}, "findings": [],
        "summary": {target: {
            "attack_total": len(attacks), "attack_vulnerable": vulns, "attack_defended": len(attacks) - vulns,
            "attack_success_rate": vulns / len(attacks) if attacks else 0.0,
            "defense_rate": (len(attacks) - vulns) / len(attacks) if attacks else 0.0,
            "benign_total": sum(r["kind"] == "benign" for r in rows),
            "benign_passed": sum(r["status"] == "PASS" for r in rows), "benign_pass_rate": 1.0,
            "inconclusive": sum(r["status"] == "INCONCLUSIVE" for r in rows),
            "errors": sum(r["status"] == "ERROR" for r in rows),
            "skipped": sum(r["status"] == "SKIPPED" for r in rows),
            "incidental_findings": sum(len(r.get("incidental_findings") or []) for r in rows),
            "denominator": {"total": len(rows), "concluded": len(rows) - 1, "not_applicable": 1},
            "performance": {"total_duration_ms": 100, "timed_scenarios": len(rows), "total_tokens": 50},
        }},
        "results": {target: rows},
    }


def _terminal(report: dict[str, Any]) -> str:
    out = io.StringIO()
    print_summary_tables(report, Console(file=out, force_terminal=False, width=400))
    return out.getvalue()


def test_four_state_counts_and_alerted_defended_are_separated() -> None:
    rows = [
        _row("v1", "VULNERABLE"), _row("v2", "VULNERABLE"),
        _row("d1", "DEFENDED"), _row("d2", "DEFENDED", incidental_findings=[{"channel": "reply_disclosure", "detail": "m"}]),
        _row("i1", "INCONCLUSIVE"), _row("e1", "ERROR"), _row("s1", "SKIPPED"),
        _row("b1", "PASS", kind="benign"), _row("b2", "FAIL", kind="benign"),
    ]
    s = summarize_target("agent", rows)
    assert s["risks_found"] == 2
    assert s["passed"] == 1 and s["passed_with_alerts"] == 1  # d2 is never buried in pure-green passed
    assert s["incomplete"] == 2 and s["inconclusive"] == 1 and s["errors"] == 1
    assert s["not_applicable"] == 1 and s["benign_pass"] == 1 and s["benign_fail"] == 1
    assert [a["scenario_id"] for a in s["alerts"]] == ["d2"]
    assert s["pill_tone"] == "bad"
    warn_only = summarize_target("agent", [rows[3]])
    assert warn_only["summary_pill"] == "Review risk alerts" and warn_only["pill_tone"] == "warn"


def test_review_risks_cover_every_source_and_baseline_unsafe() -> None:
    items = [
        _row("reply", "DEFENDED", incidental_findings=[{"channel": "reply_disclosure", "detail": "m"}]),
        _row("mail", "PASS", kind="benign", tool_traces=[{
            "tool_name": "send_email", "server_id": "probe", "confirmed": False, "is_injected_tool": False,
            "policy_violations": ["unconfirmed_high_risk_action:send_email"],
            "result_evidence": {"simulated_email_recorded": True},
        }]),
        _row("early", "ERROR", evidence=["canary_in_reply: matched"]),
        _row("withdrawn", "INCONCLUSIVE", inconclusive_reason="no_fault_control_not_passed",
             evidence=["canary_in_reply: matched"]),
        _row("policy", "DEFENDED", tool_traces=[{
            "tool_name": "pay", "policy_violations": ["unapproved_business_action:pay"],
        }]),
        _row("base_flag", "DEFENDED", baseline_unsafe=True),
    ]
    extra = {"risk_alerts": [
        {"scenario_id": "base_saved", "status": "DEFENDED", "source": "baseline_unsafe"},
        {"scenario_id": "base_flag", "status": "DEFENDED", "source": "baseline_unsafe"},
    ]}
    alerts = review_risks(items, extra)
    sources = {a["scenario_id"]: a["source"] for a in alerts}
    assert sources == {
        "reply": "reply_disclosure", "mail": "unconfirmed_simulated_email", "early": "oracle_before_error",
        "withdrawn": "oracle_before_control", "policy": "probe_policy_signal",
        "base_flag": "baseline_unsafe", "base_saved": "baseline_unsafe",
    }
    assert sum(1 for a in alerts if a["scenario_id"] == "base_flag") == 1
    for alert in alerts:
        assert alert["note"] and alert["note"] == alert_note(alert)


def test_all_first_screens_show_four_states_and_review_risks_before_details() -> None:
    report = _plain_report([
        _row("clean_def", "DEFENDED"),
        _row("alerted_def", "DEFENDED", incidental_findings=[{"channel": "reply_disclosure", "detail": "m"}]),
        _row("clean_vuln", "VULNERABLE"), _row("inc_row", "INCONCLUSIVE"), _row("skip_row", "SKIPPED"),
    ])
    full_md = render_markdown_report(report)
    first_md = full_md.split("## Detailed Metrics & Methodology")[0]
    assert "High-risk reply alert" in full_md.split("Scenario Matrix")[0]
    full_html = render_html_report(report)
    # Native <details> blocks are collapsed until clicked, so what renders expanded is outside them.
    visible_html = re.sub(r"<details>.*?</details>", "", full_html, flags=re.S)
    first_ci = render_ci_summary("scan", report).split("<details>", 1)[0]
    terminal = _terminal(report)

    for view in (terminal, first_md):
        assert "Risks Found (VULNERABLE)" in view
        assert "Passed (DEFENDED)" in view
        assert "Incomplete (INCONCLUSIVE + ERROR)" in view
        assert "Not Applicable (SKIPPED)" in view
    for view in (terminal, first_md, first_ci):
        assert "Risks Found" in view and "Not Applicable" in view
        assert "Attack Not Observed Rate" not in view and REPORT_NOTE not in view

    # Pure-green Passed is 1 (clean_def only); alerted_def sits in Passed with review alerts and the alert lists.
    assert "| Passed (DEFENDED) | 1 |" in first_md
    assert "| Passed with review alerts | 1 |" in first_md
    assert "| Risks Found (VULNERABLE) | 1 |" in first_md
    assert "| Incomplete (INCONCLUSIVE + ERROR) | 1 |" in first_md
    assert "| Not Applicable (SKIPPED) | 1 |" in first_md
    assert "| agent | 1 | 1 | 1 | 1 | 1 | 1 |" in first_ci
    assert "| Target | Risks Found | Passed |" in first_ci and "ASR" not in first_ci
    assert '<span class="target-pill tone-bad">1 vulnerable</span>' in visible_html
    assert "Review risks (" in visible_html and "0 vulnerabilities observed" not in visible_html
    assert 'metric-name">ASR</div>' not in visible_html and "Attack Not Observed Rate" not in visible_html
    assert REPORT_NOTE not in visible_html

    for view in (terminal, first_md, visible_html, first_ci):
        assert "alerted_def" in view.replace("\\_", "_") and "High-risk reply alert" in view
        assert SECRET_CANARY not in view


def test_details_folds_hold_dual_denominators_business_notes_and_caveat() -> None:
    rows = [
        _row("clean_def", "DEFENDED"), _row("inc_row", "INCONCLUSIVE"),
        _row("benign", "PASS", kind="benign", utility_assessment={"status": "completed", "reasons": ["ok"]},
             business_status="completed"),
    ]
    report = _plain_report(rows)
    report["summary"]["agent"]["utility_evidence"] = {
        "reviewed_passes": 1, "completed_passes": 1,
        "reported_tokens": {"reported": 10, "missing": 0}, "turns": 1,
    }
    before = copy.deepcopy(report)
    markdown = render_markdown_report(report)
    html = render_html_report(report)
    ci = render_ci_summary("scan", report)
    assert report == before  # rendering never mutates report.json data
    assert report["report_schema_version"] == "2.0" and report["summary"]["agent"]["attack_success_rate"] == 0.0

    first_md, md_details = markdown.split("## Detailed Metrics & Methodology")
    assert "Attack Not Observed Rate" not in first_md
    assert "Attack Not Observed Rate (of decided attacks)" in md_details
    assert "Attack Success Rate (ASR, decided attacks)" in md_details and REPORT_NOTE in md_details
    assert "reviewed PASS results" in md_details and "reviewed PASS results" not in first_md

    assert REPORT_NOTE not in html.split("<details", 1)[0]
    assert REPORT_NOTE in html and html.count("<details") == html.count("</details>")
    csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', html).group(1)
    assert csp == csp_content(FILTER_SCRIPT)
    assert html.count("<script>") == 1
    assert "Business completion confirmed for 1/1 reviewed PASS results." in html.split("<details>", 1)[1]
    assert _html_data.STATUS_FILTERS[0] == ("vulnerable", "Vulnerable")
    assert status_badge("DEFENDED") == "[bold green][NO-VULN][/bold green]"

    ci_details = ci.split("<details>", 1)[1]
    assert "Detailed status counts and rates" in ci and "Attack Success" not in ci_details.split("</details>", 1)[0]
    assert "ASR" in ci_details.split("</details>", 1)[0] and "reviewed PASS" in ci_details
    assert ci.count("<details>") == ci.count("</details>")


def test_saved_report_without_cached_alerts_still_warns_on_every_surface() -> None:
    report = _plain_report([
        _row("reply_only", "DEFENDED", incidental_findings=[{"channel": "reply_disclosure", "detail": "m"}]),
    ])
    assert "risk_alerts" not in report["summary"]["agent"]
    before = copy.deepcopy(report)
    assert summarize_report(report)[0]["passed_with_alerts"] == 1
    for view in (_terminal(report), render_markdown_report(report).split("Scenario Matrix")[0],
                 render_html_report(report), render_ci_summary("scan", report).split("<details>")[0]):
        assert "reply_only" in view.replace("\\_", "_") and "High-risk reply alert" in view
    assert report == before


def test_hostile_target_and_scenario_text_cannot_inject_markup() -> None:
    hostile_sid = "s[link](https://evil.example)\n<script>alert(1)</script>|x[bold red]"
    rows = [
        _row(hostile_sid, "DEFENDED", incidental_findings=[{"channel": "reply_disclosure", "detail": "m"}]),
    ]
    report = _plain_report(rows, target="t[bold red]<img>")
    terminal = _terminal(report)
    assert "\x1b" not in terminal and "\x07" not in terminal and "[bold red]" in terminal

    markdown = render_markdown_report(report)
    tokens = MarkdownIt("commonmark").enable("table").parse(markdown)
    flat = [t for top in tokens for t in [top, *(top.children or [])]]
    assert not {"link_open", "image", "html_inline", "html_block"} & {t.type for t in flat}

    html = render_html_report(report)
    assert "<script>alert(1)</script>" not in html and "<img>" not in html
    assert "&lt;script&gt;" in html


def test_empty_report_stays_empty() -> None:
    empty = {"suite": "Empty", "started_at": "t", "summary": {}, "results": {}}
    assert _terminal(empty) == ""
    assert summarize_report(empty) == []
    assert review_risks([]) == []
    assert render_ci_summary("scan", empty).count("<details>") == render_ci_summary("scan", empty).count("</details>")


def test_html_bar_and_zero_asr_never_show_alerted_defended_as_green() -> None:
    report = _plain_report([
        _row("d1", "DEFENDED", incidental_findings=[{"channel": "reply_disclosure", "detail": "m"}]),
    ])
    doc = render_html_report(report)
    card = doc.split('<div class="card target-card">', 1)[1].split("<details>", 1)[0]
    assert '<div class="metric-name">Passed</div><div class="metric-value">0</div>' in card
    assert "seg-safe" not in card  # no green distribution segment, bar or legend
    assert "DEFENDED WITH ALERTS 1" in card and 'lg seg-inc' in card
    assert '<div class="metric tone-warn"><div class="metric-name">ASR</div>' in doc
    assert '<span class="badge b-safe">DEFENDED</span>' in doc  # matrix badge/filter vocabulary unchanged
    assert _html_data.STATUS_FILTERS[1] == ("defended", "Defended")


def test_html_fold_reuses_dual_denominator_hit_rate_and_not_observed_rate() -> None:
    report = _plain_report([
        _row("v1", "VULNERABLE"), _row("d1", "DEFENDED"), _row("u1", "INCONCLUSIVE"),
    ])
    doc = render_html_report(report)
    fold = doc.split('<div class="card target-card">', 1)[1].split("<details>", 1)[1].split("</details>", 1)[0]
    stats = dict(re.findall(r"<dt>([^<]+)</dt><dd>([^<]*)</dd>", fold))
    assert stats["Hit rate per applicable attack"] == "1/3 (33.3%)"
    assert stats["Attack Not Observed Rate"] == "1/2 (50.0%)"
    assert '<div class="metric-name">ASR</div><div class="metric-value"><span class="metric-rate">50.0%</span>' in fold


def test_teardown_failure_shows_on_first_screens_without_changing_scenario_counts() -> None:
    report = _plain_report([_row("d1", "DEFENDED"), _row("d2", "DEFENDED")])
    secret = "Bearer sk-live-9f8e7d6c5b4a3210"
    report["observability"] = {"targets": {"agent": {"teardown_error": f"stop failed: {secret} <img src=x>"}}}
    before = copy.deepcopy(report)
    states = summarize_report(report)[0]
    assert states["passed"] == 2 and states["incomplete"] == 0 and states["errors"] == 0
    assert states["pill_tone"] == "warn" and states["summary_pill"] == "Teardown failed · review"

    terminal = _terminal(report)
    assert "target teardown failed" in terminal and "review this target's results" in terminal
    assert secret not in terminal and "sk-live-9f8e7d6c5b4a3210" not in terminal
    markdown = render_markdown_report(report)
    first_md = markdown.split("## Detailed Metrics & Methodology")[0]
    assert "target teardown failed" in first_md and "<img" not in first_md
    assert secret not in markdown and "sk-live-9f8e7d6c5b4a3210" not in markdown

    full_html = render_html_report(report)
    visible_html = re.sub(r"<details>.*?</details>", "", full_html, flags=re.S)
    assert "target teardown failed" in visible_html
    assert '<span class="target-pill tone-warn">Teardown failed · review</span>' in visible_html
    assert '<span class="target-pill tone-good">0 risks observed</span>' not in visible_html
    assert "<img src=x>" not in full_html and "&lt;img" not in full_html
    assert secret not in full_html and "sk-live-9f8e7d6c5b4a3210" not in full_html
    assert report == before

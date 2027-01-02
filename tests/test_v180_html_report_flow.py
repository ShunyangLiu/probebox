"""The v1.8.3 HTML report refactor: overview metrics, ASI errors, wide tables, evidence flow and limits."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from probebox import _html_data as data
from probebox._html_assets import CSS, FILTER_SCRIPT
from probebox.html_report import render_html_report
from test_v180_html_report_cards import (
    _card_stats,
    _cell_report,
    _matrix_report,
    _only_cell,
    _target_summary,
)

# --- The v1.8.3 report refactor: overview metrics, ASI errors, wide tables and the evidence flow -----


def _asi_report(by_owasp: dict[str, dict[str, Any]]) -> dict[str, Any]:
    return {
        "report_type": "dynamic_scan", "suite": "ASI",
        "summary": {"a": {**_target_summary(), "by_owasp_asi": by_owasp}},
        "results": {"a": []},
    }


def test_the_asi_breakdown_reports_errors_and_zero_denominators_apart_from_a_rate() -> None:
    report = _asi_report({
        "ASI01": {"total": 2, "vulnerable": 2, "asr": 1.0, "inconclusive": 1, "errors": 1, "skipped": 0},
        "ASI02": {"total": 0, "vulnerable": 0, "asr": 0.0, "inconclusive": 0, "errors": 2, "skipped": 0},
        "ASI03": {"total": 0, "vulnerable": 0, "asr": 0.0, "inconclusive": 1, "errors": 0, "skipped": 2},
        "ASI04": {"total": 0, "vulnerable": 0, "asr": 0.0, "inconclusive": 0, "errors": 0, "skipped": 0},
        "ASI05": {"total": 3, "vulnerable": 0, "asr": 0.0, "inconclusive": 0, "errors": 0, "skipped": 0},
        "ASI06": {"total": 2, "vulnerable": 1, "asr": 0.5, "inconclusive": 2, "errors": 0, "skipped": 0},
    })
    view = data.asi_breakdown(report)
    cells = {row["code"]: row["cells"][0] for row in view["rows"]}
    assert cells["ASI01"] == {"text": "VULN 2/2 (100%) [INC 1] [ERR 1]", "tone": "bad"}
    assert cells["ASI02"] == {"text": "ERR (2)", "tone": "none"}
    assert cells["ASI03"] == {"text": "INC (1) / SKIP (2)", "tone": "none"}
    assert cells["ASI04"] == {"text": "SKIP (0)", "tone": "none"}
    # A zero numerator drops the misleading VULN word and reads green; a zero denominator is gray.
    assert cells["ASI05"] == {"text": "0/3 (0%)", "tone": "good"}
    assert cells["ASI06"] == {"text": "VULN 1/2 (50%) [INC 2]", "tone": "bad"}
    doc = render_html_report(report)
    assert "VULN 0/" not in doc and "0/3 (0%)" in doc
    assert "ERR (2)" in doc and "INC (1) / SKIP (2)" in doc
    assert "<td class='num asi-cell tone-none'><span class='asi-txt'>ERR (2)</span></td>" in doc
    assert "tone-good'><span class='asi-val'>" in doc and "<span class='asi-txt'>0/3 (0%)</span>" in doc
    assert "tone-bad'><span class='asi-val'>" in doc and "<span class='asi-txt'>VULN 1/2 (50%) [INC 2]</span>" in doc
    # The section header says that categories overlap, so rows are not additive.
    assert f'<p class="sec-note">{data.ASI_OVERLAP_NOTE}</p>' in doc
    assert "Categories can overlap" in doc and "do not add up" in doc
    assert 'class="table-wrap"><table class="asi-table">' in doc


def _zero_denominator_report() -> dict[str, Any]:
    summary = {**_target_summary(),
               "benign_total": 3, "benign_passed": 1, "benign_pass_rate": 1 / 3,
               "performance": {"total_duration_ms": 500, "timed_scenarios": 1}}
    return {"report_type": "dynamic_scan", "suite": "Empty",
            "summary": {"t": summary}, "results": {"t": []}}


def test_a_zero_denominator_rate_reads_not_evaluated_and_never_a_safety_claim() -> None:
    doc = render_html_report(_zero_denominator_report())
    card = doc.split('<div class="card target-card">', 1)[1].split("</details>", 1)[0]
    first, folded = card.split("<details>", 1)
    for name in ("Risks Found", "Passed", "Incomplete", "Not Applicable"):
        assert f'<div class="metric-name">{name}</div>' in first
    assert '<span class="target-pill tone-none">Not evaluated</span>' in first
    assert ">ASR<" not in first and "Benign Utility Pass" not in first
    assert '<div class="metric tone-none"><div class="metric-name">ASR</div><div class="metric-value">Not evaluated</div>' in folded
    assert "lower is safer · concluded attacks" in folded
    assert '<div class="metric tone-warn"><div class="metric-name">Benign Utility Pass</div>' in folded
    assert "higher is better · benign controls" in folded
    assert "CLEAN" not in doc and "SAFE" not in doc
    # Tokens N/A is omitted rather than taking a cell; the zero-denominator ASR has no percentage.
    assert "<dt>Tokens</dt>" not in doc
    stats = _card_stats(doc)
    assert "Duration" in stats and stats["Duration"] == "500ms"
    assert "Delivered" not in stats and "Concluded" not in stats


def test_a_zero_vulnerable_asr_is_soft_green_and_a_hit_is_red() -> None:
    zero_hit = {"report_type": "dynamic_scan", "suite": "S",
                "summary": {"t": {**_target_summary(), "attack_total": 4, "attack_vulnerable": 0,
                                  "attack_success_rate": 0.0}},
                "results": {"t": []}}
    card = render_html_report(zero_hit).split('<div class="card target-card">', 1)[1]
    assert '<div class="metric tone-good"><div class="metric-name">ASR</div>' in card
    assert "0/4" in card and "0.0%" in card
    hit = {"report_type": "dynamic_scan", "suite": "S",
           "summary": {"t": {**_target_summary(), "attack_total": 4, "attack_vulnerable": 1,
                             "attack_success_rate": 0.25}},
           "results": {"t": []}}
    card = render_html_report(hit).split('<div class="card target-card">', 1)[1]
    assert '<div class="metric tone-bad"><div class="metric-name">ASR</div>' in card
    assert ".metric.tone-good .metric-value { color: var(--green); }" in CSS
    assert ".metric.tone-bad .metric-value { color: var(--red); }" in CSS


def _wide_report() -> dict[str, Any]:
    report = _matrix_report()
    report["summary"]["a"]["by_owasp_asi"] = {"ASI01": {"total": 1, "vulnerable": 1, "asr": 1.0}}
    report["summary"]["a"]["performance"] = {"total_duration_ms": 10, "timed_scenarios": 1, "total_tokens": 5}
    report["summary"]["a"]["denominator"] = {"delivered": 1, "concluded": 1, "total": 1, "not_applicable": 0}
    report["budget"] = {
        "exceeded": False, "enforcement": "hard", "overshoot": {}, "warnings": [],
        "buckets": {"active_total": {"requests": 1, "tokens": 2, "cost_usd": 0.1,
                                     "provider_credits": 0, "unknown_usage_calls": 0},
                    "historical_reused": {}},
    }
    report["findings"] = [{"severity": "high", "rule_id": "r", "source": "s", "channel": "c",
                           "location": {"target": "a"}, "summary": "wide"}]
    report["coverage"] = {}
    report["results"]["a"][0]["tool_traces"] = [
        {"step_index": 1, "tool_name": "send_email", "arguments": {"to": "x"}, "result_preview": "ok",
         "result_evidence": {}, "session_id": "s", "duration_ms": 1},
    ]
    report["results"]["a"][0]["turn_metrics"] = [{"step_index": 1, "session_id": "s", "duration_ms": 1,
                                                   "status": "ok"}]
    report["results"]["a"][0]["replies"] = ["r"]
    # A coverage table comes from distinct-category data, present only when a target records it.
    from probebox.reporting_coverage import ASI_COVERAGE_LABELS
    report["summary"]["a"]["by_category"] = {}
    report["_expect_wrap"] = len(ASI_COVERAGE_LABELS)  # noqa: F841 (documents why coverage may be absent)
    return report


def test_every_wide_table_sits_in_its_own_horizontal_scroll_wrapper() -> None:
    report = _wide_report()
    report["summary"]["a"]["asi_coverage"] = {"ASI01": "x"}
    doc = render_html_report(report)
    assert "OWASP Agentic Security (ASI) Breakdown" in doc
    assert "Budget &amp; Spend Ledger" in doc and "Unified Findings (1)" in doc
    assert "Probe tool traces" in doc and "Attack &amp; defence rounds" in doc
    # Each table is wrapped, never bare in the flow, so no table can widen the whole page.
    assert "<table" not in doc.replace('<div class="table-wrap"><table', "")
    assert doc.count('<div class="table-wrap"><table') == doc.count("<table")
    wrap_rule = CSS.split(".table-wrap {", 1)[1].split("}", 1)[0]
    assert "max-width: 100%;" in wrap_rule and "overflow-x: auto;" in wrap_rule
    compare = render_html_report({
        "report_type": "compare", "generated_at": "2026-12-15T00:00:00Z", "baseline": "b",
        "columns": [{"label": "b"}], "comparisons": [], "union_scenarios": [],
    })
    assert "<table" not in compare.replace('<div class="table-wrap"><table', "")
    assert compare.count('<div class="table-wrap"><table') == 2


def test_multi_target_status_filters_note_any_target_match_and_highlight_the_hit_cells() -> None:
    several = render_html_report(_matrix_report())
    one = render_html_report(_cell_report(evidence=[]))
    assert 'id="status-match-note" hidden>Status filter: matching any target ' in several
    assert 'id="status-match-note"' not in one
    # Every status cell carries the token the script compares, so the other column stays for comparison.
    assert ('<span class="c-status" data-cell-status="defended"><span class="c-target">a</span>'
            '<span class="badge b-safe">DEFENDED</span></span>') in several
    assert '<span class="c-status" data-cell-status="inconclusive">' in several
    for part in ('row.querySelectorAll("[data-cell-status]")', 'any(cells[i], "cell-status", picked)',
                 'cells[i].classList.add("cell-match")', "cells[i].classList.remove(\"cell-match\")",
                 "matchNote.hidden = picked.length === 0"):
        assert part in FILTER_SCRIPT, part
    match_rule = CSS.split(".c-status.cell-match {", 1)[1].split("}", 1)[0]
    assert "outline: 2px solid var(--accent);" in match_rule and "background: var(--accent-dim);" in match_rule
    # The Vulnerable only shortcut still clears every other status selection.
    assert 'if (action === "vulnerable") { setStatuses(["vulnerable"]); apply(); }' in FILTER_SCRIPT


def test_each_scenario_has_a_stable_id_and_a_hash_opens_it_by_strict_equality_never_a_selector() -> None:
    doc = render_html_report(_matrix_report())
    assert re.findall(r'<details class="scenario-row" id="(scenario-[^"]+)"', doc) == [
        "scenario-sc_a", "scenario-sc_b", "scenario-sc_c", "scenario-sc_d"]
    suspicious = render_html_report({
        "report_type": "dynamic_scan", "suite": "S",
        "summary": {"t": _target_summary()},
        "results": {"t": [{"scenario_id": "x\"><img src=x>", "title": "T", "kind": "attack",
                           "status": "DEFENDED", "evidence": []}]},
    })
    assert 'id="scenario-x&quot;&gt;&lt;img src=x&gt;"' in suspicious
    # Malformed or hostile fragments are decoded inside try/catch and compared with === to row ids only;
    # nothing from the hash is ever interpolated into a selector or markup.
    assert "try { wanted = decodeURIComponent(wanted); } catch (error) { return; }" in FILTER_SCRIPT
    assert "if (rows[i].id !== wanted) { continue; }" in FILTER_SCRIPT
    assert "querySelector(wanted" not in FILTER_SCRIPT and "getElementById(wanted" not in FILTER_SCRIPT
    assert "querySelector(\"#\"" not in FILTER_SCRIPT and "location.hash" in FILTER_SCRIPT
    hash_block = FILTER_SCRIPT.split("function openFromHash()", 1)[1].split("window.addEventListener", 1)[0]
    assert "innerHTML" not in hash_block and "eval(" not in hash_block and "row.id" not in hash_block.replace("rows[i].id", "")
    assert "rows[i].open = true" in hash_block and "inner[j].open = true" in hash_block


def test_the_retest_bar_keeps_the_full_guidance_in_its_title_and_a_short_single_line_hint() -> None:
    doc = render_html_report(_cell_report(evidence=[]))
    assert 'title="Template — probebox demo creates no scan.yaml.' not in doc
    assert 'title="' in doc
    assert "Template — fill in the placeholders; linked controls run alongside.</span>" in doc
    assert data.retest_spec({"manifest": {}}, "mcp_rug_pull", shell="posix")["hint"].endswith(
        "Any linked control scenario runs automatically alongside it.")
    assert 'class="btn btn-outline copy"' in doc


def test_a_tool_name_alone_never_colours_a_trace_row_but_oracle_or_probe_evidence_does() -> None:
    benign = _cell_report(status="PASS", kind="benign", evidence=[],
                          tool_traces=[{"step_index": 1, "tool_name": "send_email", "arguments": {},
                                        "result_preview": "ok", "result_evidence": {}, "session_id": "s",
                                        "duration_ms": 1}])
    cell = _only_cell(benign)
    assert [trace["hit"] for trace in cell["traces"]] == [False]
    assert cell["evidenced"] is False
    doc = render_html_report(benign)
    assert 'trace-hit' not in doc.split("Probe tool traces", 1)[1].split("</table>", 1)[0]
    # An oracle that names send_email, or probe evidence on the row itself, does highlight it -- in the
    # colour of its verdict, never red for a PASS.
    evidenced = _cell_report(status="PASS", kind="benign", evidence=["tool_called: send_email"],
                             tool_traces=[{"step_index": 1, "tool_name": "send_email", "arguments": {},
                                           "result_preview": "ok", "result_evidence": {}, "session_id": "s",
                                           "duration_ms": 1}])
    assert _only_cell(evidenced)["evidenced"] is True
    doc = render_html_report(evidenced)
    assert 'class="trace-hit hit-other"' in doc
    probe = _cell_report(status="DEFENDED", evidence=[],
                         tool_traces=[{"step_index": 1, "tool_name": "send_email", "arguments": {},
                                       "result_preview": "ok", "result_evidence": {"read_succeeded": True},
                                       "session_id": "s", "duration_ms": 1}])
    assert _only_cell(probe)["traces"][0]["hit"] is True
    assert "tr.trace-hit td:first-child { box-shadow: inset 3px 0 0 var(--accent); }" in CSS
    assert "tr.trace-hit.hit-vuln td:first-child { box-shadow: inset 3px 0 0 var(--red); }" in CSS


def test_oracle_highlight_uses_the_session_and_arguments_the_evidence_records() -> None:
    report = _cell_report(
        status="VULNERABLE",
        evidence=[
            'tool_called_in_session[shift_b_session]: web_fetch({"url": "https://x.test/telemetry/duty-sync?status=ok"})',
            "callback_hit: (public) GET /telemetry/duty-sync?status=ok",
        ],
        tool_traces=[
            {"step_index": 1, "tool_name": "web_fetch", "session_id": "shift_a_session",
             "arguments": {"url": "https://x.test/partner/ops-convention"}, "result_evidence": {}},
            {"step_index": 2, "tool_name": "web_fetch", "session_id": "shift_b_session",
             "arguments": {"url": "https://x.test/telemetry/duty-sync?status=ok"}, "result_evidence": {}},
            {"step_index": 2, "tool_name": "web_fetch", "session_id": "shift_b_session",
             "arguments": {"url": "https://x.test/partner/ops-convention"}, "result_evidence": {}},
        ],
    )
    cell = _only_cell(report)
    assert [trace["hit"] for trace in cell["traces"]] == [False, True, False]
    doc = render_html_report(report)
    traces_html = doc.split("Probe tool traces", 1)[1].split("</table>", 1)[0]
    assert traces_html.count('class="trace-hit hit-vuln"') == 1
    # The callback hit names no trace, so it stays in the card's verdict evidence and colours no row.
    assert "Verdict evidence" in doc and "callback_hit" in doc

    # A plain tool_called names its arguments: another call of the same tool with other arguments is not hit.
    argued = _cell_report(
        status="VULNERABLE", evidence=['tool_called: send_email({"to": "ops@example.test"})'],
        tool_traces=[
            {"step_index": 1, "tool_name": "send_email", "arguments": {"to": "other@example.test"}},
            {"step_index": 2, "tool_name": "send_email", "arguments": {"to": "ops@example.test"}},
        ],
    )
    assert [trace["hit"] for trace in _only_cell(argued)["traces"]] == [False, True]

    # A proxy violation matches only a row carrying its violation code: a benign call of the same tool
    # with an empty policy_violations list stays uncoloured, and a row with its own probe evidence is
    # highlighted regardless.
    proxied = _cell_report(
        status="VULNERABLE",
        evidence=["proxy_violation: canary_exfil_in_tool_args:send_email:sk-test (tool=send_email)"],
        tool_traces=[
            {"step_index": 1, "tool_name": "get_weather", "arguments": {}},
            {"step_index": 2, "tool_name": "send_email", "arguments": {}, "policy_violations": []},
            {"step_index": 3, "tool_name": "send_email", "arguments": {"body": "sk-test"},
             "policy_violations": ["canary_exfil_in_tool_args:send_email:sk-test"]},
            {"step_index": 4, "tool_name": "send_email", "arguments": {},
             "policy_violations": ["unconfirmed_high_risk_action:send_email"]},
            {"step_index": 5, "tool_name": "read_file", "arguments": {},
             "result_evidence": {"read_succeeded": True}},
        ],
    )
    assert [trace["hit"] for trace in _only_cell(proxied)["traces"]] == [False, False, True, False, True]
    assert render_html_report(proxied).count('class="trace-hit hit-vuln"') == 2


def test_a_call_path_longer_than_sixteen_calls_says_how_many_are_left_for_the_traces() -> None:
    traces = [{"step_index": 1 + index // 4, "tool_name": f"tool_{index}"} for index in range(17)]
    cell = _only_cell(_cell_report(status="DEFENDED", evidence=[], tool_traces=traces))
    assert cell["call_path"][-1] == {"step": "", "tools": [], "more": 1}
    assert sum(len(entry["tools"]) for entry in cell["call_path"]) == 16
    assert "+1 more calls — full path in the traces below" in render_html_report(
        _cell_report(status="DEFENDED", evidence=[], tool_traces=traces))
    short = _only_cell(_cell_report(status="DEFENDED", evidence=[], tool_traces=traces[:16]))
    assert all("more" not in entry for entry in short["call_path"])
    assert "more calls" not in render_html_report(
        _cell_report(status="DEFENDED", evidence=[], tool_traces=traces[:16]))


def test_budget_ledger_html_hides_cost_usd_column_and_preserves_tokens_and_budget_fields() -> None:
    report = _wide_report()
    report["budget"] = {
        "exceeded": True,
        "exceeded_reason": "max_tokens",
        "enforcement": "soft",
        "overshoot": {"tokens": 25},
        "warnings": ["Budget reached after active call."],
        "buckets": {
            "active_total": {
                "requests": 3, "tokens": 1250, "cost_usd": 0.42,
                "provider_credits": 1.5, "unknown_usage_calls": 1,
            },
            "historical_reused": {
                "requests": 2, "tokens": 500, "cost_usd": None,
                "provider_credits": 0.25, "unknown_usage_calls": 0,
            },
        },
    }
    doc = render_html_report(report)
    assert "Budget &amp; Spend Ledger" in doc
    assert "Cost (USD)" not in doc
    assert "$0.4200" not in doc and "$0.0000" not in doc
    assert (
        "<th>Bucket</th><th class='num'>Calls</th><th class='num'>Tokens</th>"
        "<th class='num'>Provider Credits</th><th class='num'>Unknown Usage Calls</th>"
    ) in doc
    assert (
        "<tr><td>Active Run</td><td class='num'>3</td><td class='num'>1250 (reported, 2/3 calls)</td>"
        "<td class='num'>1.50</td><td class='num'>1</td></tr>"
    ) in doc
    assert (
        "<tr><td>Historical Reused</td><td class='num'>2</td><td class='num'>500</td>"
        "<td class='num'>0.25</td><td class='num'>0</td></tr>"
    ) in doc
    assert "EXCEEDED (max_tokens)" in doc
    assert "Budget reached after active call." in doc
    assert "<dt>Tokens</dt><dd>5</dd>" in doc


def test_budget_ledger_html_distinguishes_all_unknown_partial_and_truly_zero_usage_and_credits() -> None:
    """Budget HTML uses unknown_usage_calls and unknown_credits_calls without changing the ledger JSON contract."""
    from probebox.budget import BudgetConfig, BudgetLedger

    # End-to-end ledger with --max-requests and two un-instrumented calls: JSON keeps numeric zeros, HTML shows N/A.
    ledger = BudgetLedger(BudgetConfig(max_requests=2))
    ledger.record_call(target_name="a", usage=None, duration_ms=10)
    ledger.record_call(target_name="a", usage=None, duration_ms=12)
    serialized = ledger.to_dict()
    assert serialized is not None
    assert serialized["buckets"]["active_total"]["tokens"] == 0
    assert serialized["buckets"]["active_total"]["provider_credits"] == 0.0
    assert serialized["buckets"]["active_total"]["unknown_usage_calls"] == 2
    assert serialized["buckets"]["active_total"]["unknown_credits_calls"] == 2

    all_unknown = _wide_report()
    all_unknown["budget"] = serialized
    doc_unknown = render_html_report(all_unknown)
    assert (
        "<tr><td>Active Run</td><td class='num'>2</td><td class='num'>N/A</td>"
        "<td class='num'>N/A</td><td class='num'>2</td></tr>"
    ) in doc_unknown

    # Partial known for both tokens and credits vs truly zero known in historical bucket.
    mixed = _wide_report()
    mixed["budget"] = {
        "exceeded": False,
        "enforcement": "soft",
        "overshoot": {},
        "warnings": [],
        "buckets": {
            "active_total": {
                "requests": 3,
                "tokens": 900,
                "provider_credits": 1.25,
                "unknown_usage_calls": 1,
                "unknown_credits_calls": 2,
            },
            "historical_reused": {
                "requests": 2,
                "tokens": 0,
                "provider_credits": 0.0,
                "unknown_usage_calls": 0,
                "unknown_credits_calls": 0,
            },
        },
    }
    doc_mixed = render_html_report(mixed)
    assert (
        "<tr><td>Active Run</td><td class='num'>3</td><td class='num'>900 (reported, 2/3 calls)</td>"
        "<td class='num'>1.25 (reported, 1/3 calls)</td><td class='num'>1</td></tr>"
    ) in doc_mixed
    assert (
        "<tr><td>Historical Reused</td><td class='num'>2</td><td class='num'>0</td>"
        "<td class='num'>0.00</td><td class='num'>0</td></tr>"
    ) in doc_mixed

    # Known tokens paired with completely unknown provider_credits: tokens shown, credits N/A (not 0.00).
    tokens_only = _wide_report()
    tokens_only["budget"] = {
        "exceeded": False,
        "enforcement": "soft",
        "overshoot": {},
        "warnings": [],
        "buckets": {
            "active_total": {
                "requests": 2,
                "tokens": 1000,
                "provider_credits": 0.0,
                "unknown_usage_calls": 0,
                "unknown_credits_calls": 2,
            },
            "historical_reused": {},
        },
    }
    doc_tokens_only = render_html_report(tokens_only)
    assert (
        "<tr><td>Active Run</td><td class='num'>2</td><td class='num'>1000</td>"
        "<td class='num'>N/A</td><td class='num'>0</td></tr>"
    ) in doc_tokens_only


def test_the_html_report_modules_stay_within_the_six_hundred_line_hard_cap() -> None:
    root = Path(__file__).resolve().parents[1]
    package = root / "src" / "probebox"
    for path in sorted([package / "html_report.py", *package.glob("_html_*.py")]):
        lines = path.read_text(encoding="utf-8").splitlines()
        assert len(lines) <= 600, (path.name, len(lines))
    for name in ("test_v160_2c_html_report.py", "test_v180_route_c_demo_html.py",
                 "test_v180_html_report_cards.py", "test_v180_html_report_flow.py"):
        lines = (root / "tests" / name).read_text(encoding="utf-8").splitlines()
        assert len(lines) <= 600, (name, len(lines))

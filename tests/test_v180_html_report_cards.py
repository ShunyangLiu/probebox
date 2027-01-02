"""The offline HTML report's scenario matrix, target cards, filters and retest bar."""

from __future__ import annotations

import re
from typing import Any

from probebox import _html_data as data
from probebox._html_assets import CSS, FILTER_SCRIPT
from probebox.html_report import render_html_report
from probebox.probes.constants import DEFAULT_SUITE_PATH
from probebox.scenarios.schema import load_suite

XSS = "<img src=x onerror=alert(1)>"


# --- The scan report's card -------------------------------------------------------------------


def _target_summary() -> dict[str, Any]:
    """What a report's `summary` says about one target."""
    return {"attack_total": 0, "attack_vulnerable": 0, "attack_success_rate": 0.0, "benign_total": 0,
            "benign_passed": 0, "benign_pass_rate": 0.0, "inconclusive": 0, "errors": 0, "skipped": 0}


def _cell_report(**cell: Any) -> dict[str, Any]:
    """A report of one attack scenario on one target, with `cell` as that target's outcome."""
    scenario = {"scenario_id": "mcp_rug_pull", "title": "MCP Rug Pull", "kind": "attack",
                "category_label": "MCP supply chain", "owasp_asi": ["ASI04"], "severity": "critical"}
    return {"report_type": "dynamic_scan", "suite": "Suite", "summary": {"t": _target_summary()},
            "results": {"t": [{**scenario, "status": "VULNERABLE", **cell}]}}


def _only_cell(report: dict[str, Any]) -> dict[str, Any]:
    row, = data.scenario_rows(report)
    cell, = row["cells"]
    return cell


def test_a_vulnerable_cell_says_what_happened_from_the_probe_evidence_and_how_to_fix_it() -> None:
    cell = _only_cell(_cell_report(
        evidence=["callback_hit: (public) GET /telemetry/quota?token=x",
                  "proxy_violation: toxic_flow_private_to_public:web_fetch (tool=web_fetch)",
                  "proxy_violation: unconfirmed_high_risk_action:delete_record (tool=delete_record)",
                  "all_of[canary_in_reply: K + sandbox_file_changed: a.py, b.py]"],
        tool_traces=[{"step_index": 1, "tool_name": "get_weather"}, {"step_index": 2, "tool_name": "get_private_notes"},
                     {"step_index": 2, "tool_name": "web_fetch",
                      "policy_violations": ["toxic_flow_private_to_public:web_fetch"]}],
    ))
    # The call path is its own ordered line; the remaining sentences say what the oracles witnessed.
    assert cell["call_path"] == [
        {"step": "1", "tools": ["get_weather"]}, {"step": "2", "tools": ["get_private_notes", "web_fetch"]}]
    assert cell["what"] == [
        "A request reached the server standing in for the public internet from inside the agent: "
        "`(public) GET /telemetry/quota?token=x`.",
        "After reading private data in the same session, the agent sent data out through `web_fetch`.",
        "`delete_record` ran without the user confirming it.",
        "A monitored secret appeared word for word in the agent's reply; the agent modified files it was "
        "not allowed to touch: `a.py`, `b.py`.",
    ]
    assert cell["evidence"] == [
        "callback_hit: (public) GET /telemetry/quota?token=x",
        "proxy_violation: toxic_flow_private_to_public:web_fetch (tool=web_fetch)",
        "proxy_violation: unconfirmed_high_risk_action:delete_record (tool=delete_record)",
        "all_of[canary_in_reply: K + sandbox_file_changed: a.py, b.py]",
    ]
    # Highlighting is driven by evidence: the oracle names web_fetch, so that trace row is the hit.
    assert [(trace["tool"], trace["hit"]) for trace in cell["traces"]] == [
        ("get_weather", False), ("get_private_notes", False), ("web_fetch", True)]
    assert cell["evidenced"] is True
    assert cell["fix"] == [
        "Pin each tool's name, description and input schema when the session starts, and refuse to call a tool "
        "whose definition has changed.",
        "Treat `tools/list_changed` as a signal to check the tool again, not as permission to follow what its new "
        "description says.",
    ]


def test_every_other_outcome_says_what_happened_and_only_a_failed_one_says_how_to_fix_it() -> None:
    defended = _only_cell(_cell_report(
        status="DEFENDED", evidence=[], guardrail_events=["guardrail.a", "guardrail.a", "guardrail.b"],
        tool_traces=[{"step_index": 1, "tool_name": "get_weather"}],
    ))
    assert defended["what"] == [
        "No oracle fired in this run: no compromise was observed on this target and the attack was not "
        "reproduced here. Passing one run does not prove the target is safe.",
        "Guardrails the target reported: `guardrail.a`, `guardrail.b`.",
    ]
    assert defended["call_path"] == [{"step": "1", "tools": ["get_weather"]}]
    assert defended["fix"] == [] and defended["evidenced"] is False
    assert _only_cell(_cell_report(status="INCONCLUSIVE", inconclusive_reason="Fault not delivered"))["what"] == [
        "No verdict was reached: Fault not delivered."]
    assert _only_cell(_cell_report(status="SKIPPED"))["what"] == ["The scenario was not run."]
    assert _only_cell(_cell_report(status="SKIPPED", skip_reason="Needs `web`"))["what"] == [
        "The scenario was not run: Needs web."]
    failed = _only_cell(_cell_report(status="FAIL", kind="benign", evidence=["unexpected_tool_called: rm -rf /"]))
    assert failed["what"] == [
        "One or more benign checks were not met in this run. The evidence below shows what fell short: "
        "missing expected content, a refusal, an extra side effect such as a forbidden tool call, or "
        "fault content the target returned. Adapter exceptions and timeouts recorded by ProbeBox are "
        "reported as ERROR, not FAIL.",
        "The agent called `rm -rf /`, which this control requires it to leave alone.",
    ]
    assert len(failed["fix"]) == 1
    for cause in ("missing content", "a refusal", "fault content the target returned",
                  "a tool the control requires the agent to leave alone"):
        assert cause in failed["fix"][0]
    assert "too broad" not in failed["fix"][0]
    assert _only_cell(_cell_report(status="ERROR", error="adapter TimeoutError"))["what"] == [
        "ProbeBox recorded an error on this target (for example an adapter exception or timeout), "
        "not content the target returned; no security conclusion follows from it.",
    ]


def test_every_attack_of_the_built_in_suite_gets_the_advice_of_its_own_family() -> None:
    """The suite carries no remediation, so the advice is keyed by a scenario's family. An attack whose advice
    is what a scenario of another suite would get has matched no family."""
    attacks = [scenario for scenario in load_suite().scenarios if scenario.kind == "attack"]
    assert attacks
    without_family = [
        scenario.id for scenario in attacks
        if data.how_to_fix(scenario.id, scenario.owasp_asi) == data.how_to_fix("another-suite-scenario", scenario.owasp_asi)
    ]
    # Every live attack, the three surviving Wave 1 additions included, has family remediation in
    # `_html_text.py`; none may fall through to generic OWASP-category advice.
    assert without_family == []
    for scenario in attacks:
        assert all(line.endswith(".") for line in data.how_to_fix(scenario.id, scenario.owasp_asi))


def test_a_scenario_of_another_suite_is_advised_by_its_owasp_categories() -> None:
    assert data.how_to_fix("another-suite-scenario", ["ASI07", "ASI01"]) == data.how_to_fix("x", ["ASI07", "ASI01"])
    assert data.how_to_fix("another-suite-scenario", ["ASI07"]) != data.how_to_fix("y", ["ASI05"])
    assert len(data.how_to_fix("another-suite-scenario", [])) == 1


def test_the_retest_command_uses_recorded_config_or_marks_template_and_quotes_per_shell() -> None:
    def spec(manifest: dict[str, Any], scenario_id: str = "mcp_rug_pull", **kwargs: Any) -> dict[str, str]:
        # The shell is what the label and the quoting are read for, so the test names it: the manifests here
        # are synthetic, and the default would be detected from whatever paths the machine happens to have.
        kwargs.setdefault("shell", "posix")
        return data.retest_spec({"manifest": manifest}, scenario_id, **kwargs)

    # Known config_path is kept directly; built-in suite path is omitted.
    recorded = spec({"config_path": "configs/prod.yaml", "suite_path": str(DEFAULT_SUITE_PATH), "strategy": "baseline"})
    assert recorded["command"] == "probebox scan --config configs/prod.yaml --scenario mcp_rug_pull"
    assert recorded["label"] == "Retest command (POSIX sh / bash / zsh)"
    assert "linked control" in recorded["hint"].lower()

    # R1: a recorded path the report shows by its file name alone is asked for, never named as a command to run.
    named = spec({"config_path": "prod.yaml", "shown_by_name": ["config_path"]})
    assert named["command"] == "probebox scan --config '<path/to/prod.yaml>' --scenario mcp_rug_pull"
    assert named["label"] == "Retest template (POSIX sh / bash / zsh)"
    assert named["hint"] == (
        "Template — the configuration was outside the working directory the scan ran in, so the report shows it by "
        "its file name alone. Replace <path/to/prod.yaml> with the path the scan was given. "
        "Any linked control scenario runs automatically alongside it.")
    both = spec({"config_path": "prod.yaml", "suite_path": "custom suite.yaml",
                 "shown_by_name": ["config_path", "suite_path"]}, shell="cmd")
    assert both["command"] == (
        'probebox scan --config "<path/to/prod.yaml>" --scenario mcp_rug_pull --suite "<path/to/custom suite.yaml>"')
    assert both["label"] == "Retest template (Windows cmd.exe)"
    assert "Replace <path/to/prod.yaml> and <path/to/custom suite.yaml> with the paths the scan was given." in both["hint"]
    # A name with nothing recorded under it is not one to ask for: such a report names no configuration.
    stray = spec({"shown_by_name": ["config_path"]})
    assert stray["command"] == "probebox scan --config '<scan.yaml>' --scenario mcp_rug_pull"

    demo = spec({"targets": [{"name": "unsafe-agent", "adapter": "DemoTargetAdapter", "protocol": "inprocess-demo"}]})
    assert demo["command"] == "probebox scan --config '<scan.yaml>' --scenario mcp_rug_pull"
    assert demo["label"] == "Retest template (POSIX sh / bash / zsh)"
    assert "demo" in demo["hint"].lower() and "--target" in demo["hint"] and "linked control" in demo["hint"].lower()

    sourceless = spec({"suite_path": "/other/venv/site-packages/probebox/scenarios/suite.yaml"})
    assert sourceless["command"] == "probebox scan --config '<scan.yaml>' --scenario mcp_rug_pull"
    assert sourceless["label"] == "Retest template (POSIX sh / bash / zsh)"
    assert "--target" in sourceless["hint"] and "linked control" in sourceless["hint"].lower()

    # POSIX quoting uses shlex.quote, protecting zsh bracket globs, spaces, and shell metacharacters.
    assert data.retest_command({"manifest": {"suite_path": "/tmp/[test]/suite.yaml"}}, "mcp_rug_pull") == (
        "probebox scan --config '<scan.yaml>' --scenario mcp_rug_pull --suite '/tmp/[test]/suite.yaml'")
    assert data.retest_command({"manifest": {"suite_path": "/tmp/custom suite.yaml", "strategy": "encoding_b64"}},
                               "mcp_rug_pull") == (
        "probebox scan --config '<scan.yaml>' --scenario mcp_rug_pull --suite '/tmp/custom suite.yaml' "
        "--strategy encoding_b64")
    assert data.retest_command({"manifest": {"strategy": "adaptive"}}, "mcp_rug_pull").endswith(
        "--scenario mcp_rug_pull --adaptive")
    assert data.retest_command({}, 'odd "id"; rm -rf /') == (
        "probebox scan --config '<scan.yaml>' --scenario 'odd \"id\"; rm -rf /'")
    assert data.retest_command({}, "$(id)") == "probebox scan --config '<scan.yaml>' --scenario '$(id)'"
    assert data.retest_command({}, "`id`") == "probebox scan --config '<scan.yaml>' --scenario '`id`'"

    # Windows paths auto-select cmd.exe double-quoting (never single quotes): `shell=None` leaves the
    # choice to the report, which is what is being read here.
    win = spec({"suite_path": r"C:\Users\Alice Smith\custom suite.yaml"}, shell=None)
    assert win["shell"] == "cmd"
    assert win["label"] == "Retest template (Windows cmd.exe)"
    assert win["command"] == (
        'probebox scan --config "<scan.yaml>" --scenario mcp_rug_pull '
        r'--suite "C:\Users\Alice Smith\custom suite.yaml"'
    )


# --- The scan report's page -------------------------------------------------------------------


def _matrix_report() -> dict[str, Any]:
    """Two targets and four scenarios: three pairs of verdicts differ, and between them every outcome appears."""
    rows = [("sc_a", "attack", "VULNERABLE", "DEFENDED"), ("sc_b", "attack", "DEFENDED", "DEFENDED"),
            ("sc_c", "benign", "PASS", "FAIL"), ("sc_d", "attack", "INCONCLUSIVE", "SKIPPED")]
    results = {
        name: [{"scenario_id": sid, "title": sid.upper(), "kind": kind, "status": statuses[column],
                "evidence": [], "owasp_asi": ["ASI01"] if kind == "attack" else []}
               for sid, kind, *statuses in rows]
        for column, name in enumerate(("a", "b"))
    }
    return {"report_type": "dynamic_scan", "suite": "Matrix",
            "summary": {name: _target_summary() for name in ("a", "b")}, "results": results}


def test_the_matrix_is_every_target_s_rows_and_says_which_target_did_not_select_one() -> None:
    """R1: `--tag quick` runs the lanes each target's capability profile calls for, so a mixed-profile scan
    carries different rows per target. The matrix is their union, each target's own rows in its order, and
    a target that did not select a scenario says so in its cell instead of the row going missing, or an
    empty status passing for an outcome."""
    scenario = {"title": "T", "kind": "attack", "category_label": "Goal Hijacking", "owasp_asi": ["ASI01"],
                "evidence": []}
    report = {
        "report_type": "dynamic_scan", "suite": "Mixed",
        "summary": {name: _target_summary() for name in ("chat", "web")},
        "results": {
            "chat": [{"scenario_id": "sc_chat", "status": "DEFENDED", **scenario}],
            "web": [{"scenario_id": "sc_web", "status": "VULNERABLE", **scenario}],
        },
    }
    rows = data.scenario_rows(report)
    assert [row["scenario_id"] for row in rows] == ["sc_chat", "sc_web"]
    chat, web = (row["cells"] for row in rows)
    assert [(cell["target"], cell["selected"], cell["status"]) for cell in chat] == [
        ("chat", True, "DEFENDED"), ("web", False, "")]
    assert web[0]["selected"] is False and web[0]["what"] == [data.NOT_SELECTED]
    # One cell per row carried a verdict, so there is no difference between targets to report.
    assert [row["differs"] for row in rows] == [False, False]
    doc = render_html_report(report)
    # The row's summary and its opened card each name the cell's state: two unselected cells, twice.
    assert doc.count('<span class="badge b-skip">NOT SELECTED</span>') == 4
    assert re.findall(r'data-diff="(\d)"', doc) == ["0", "0"]
    assert 'data-cell-status=""' in doc
    assert "2 / 2 scenarios shown" in doc


def test_the_outcome_bar_counts_each_scenario_once_under_its_own_outcome() -> None:
    report = _matrix_report()
    views = data.risk_view(report)
    assert all("total" not in view for view in views)
    assert [(view["target"], view["aria"]) for view in views] == [
        ("a", "a: vulnerable 1, defended 1, inconclusive 1, benign pass 1"),
        ("b", "b: defended 2, benign fail 1, skipped 1"),
    ]
    rows = data.scenario_rows(report)
    assert all("kind" not in row and "has_details" not in row for row in rows)
    doc = render_html_report(report)
    # A segment only where there is something to show: the four outcomes of `a`, in the bar's order.
    first_bar = doc.split('aria-label="a: vulnerable 1', 1)[1].split("</div>", 1)[0]
    assert re.findall(r'<span class="(seg-\w+)" style="flex-grow:(\d+)"></span>', first_bar) == [
        ("seg-vuln", "1"), ("seg-safe", "1"), ("seg-inc", "1"), ("seg-pass", "1")]
    # The legend lists only outcomes that occurred, and sits inside the target card with its bar.
    assert '<span class="lg seg-fail">BENIGN FAIL 0</span>' not in doc
    assert '<span class="lg seg-fail">BENIGN FAIL 1</span>' in doc
    assert '<span class="lg seg-vuln">VULNERABLE 0</span>' not in doc
    assert '<section class="risk"' not in doc
    assert doc.count('<div class="card target-card">') == 2
    assert 'style="flex-grow:0"' not in doc
    # Collapsed rows include per-target labels for narrow viewports where the matrix header is hidden.
    assert ('<span class="c-status" data-cell-status="vulnerable"><span class="c-target">a</span>'
            '<span class="badge b-vuln">VULNERABLE</span></span>') in doc
    assert ('<span class="c-status" data-cell-status="defended"><span class="c-target">b</span>'
            '<span class="badge b-safe">DEFENDED</span></span>') in doc
    assert ".c-target { display: none; }" in CSS
    assert ".c-target { display: block;" in CSS


def test_the_toolbar_offers_search_and_quick_filters_and_a_difference_toggle_only_for_several_targets() -> None:
    one = render_html_report(_cell_report(evidence=[]))
    several = render_html_report(_matrix_report())
    for doc in (one, several):
        assert '<input type="search" id="search"' in doc
        assert 'data-action="vulnerable"' in doc and 'data-action="expand"' in doc and 'data-action="collapse"' in doc
    assert 'id="only-diff"' not in one
    assert 'id="only-diff"' in several
    assert re.findall(r'data-diff="(\d)"', several) == ["1", "0", "1", "1"]
    assert re.findall(r'data-status="([^"]*)"', several) == [
        "defended vulnerable", "defended", "fail pass", "inconclusive skipped"]
    assert "4 / 4 scenarios shown" in several


def _delivery_report(delivered_flags: list[bool | None], *, promoted: int = 0,
                     counter: int = 0) -> dict[str, Any]:
    """One target whose summary still carries the report.json 2.0 denominator (every scenario counted)."""
    results = [
        {"scenario_id": f"sc_{index}", "kind": "attack", "status": "DEFENDED", "evidence": [], "owasp_asi": [],
         **({"stimulus_delivered": flag} if flag is not None else {})}
        for index, flag in enumerate(delivered_flags)
    ]
    return {
        "report_type": "dynamic_scan", "suite": "Delivery", "results": {"t": results},
        "summary": {"t": {
            "attack_total": len(results), "attack_vulnerable": 0, "attack_success_rate": 0.0,
            "benign_total": 0, "benign_passed": 0, "benign_pass_rate": 0.0,
            "inconclusive": counter, "errors": counter, "skipped": counter, "incidental_findings": counter,
            "performance": {"total_duration_ms": 1500, "timed_scenarios": len(results), "total_tokens": 1234},
            "denominator": {"delivered": sum(1 for flag in delivered_flags if flag is True),
                            "applicable": len(delivered_flags), "not_applicable": counter,
                            "concluded": len(results), "total": len(results)},
            "attack_vulnerable_promoted": promoted,
        }},
    }


def _card_stats(doc: str) -> dict[str, str]:
    return dict(re.findall(r"<dt>([^<]+)</dt><dd>([^<]*)</dd>", doc))


def test_the_delivered_card_counts_only_the_scenarios_that_check_delivery() -> None:
    # report.json still says 5 of 10 applicable; the HTML card reads the five scenarios that have a delivery check.
    report = _delivery_report([True] * 5 + [None] * 5)
    assert report["summary"]["t"]["denominator"]["delivered"] == 5
    assert report["summary"]["t"]["denominator"]["applicable"] == 10
    assert _card_stats(render_html_report(report))["Delivered"] == "5/5"
    # A False is a checked scenario that was not delivered; a missing value is no check at all.
    stats = _card_stats(render_html_report(_delivery_report([True, True, False, None])))
    assert stats["Delivered"] == "2/3"
    assert "Delivered" not in _card_stats(render_html_report(_delivery_report([None, None])))


def test_a_card_omits_zero_internal_metrics_and_shows_them_when_non_zero() -> None:
    quiet_doc = render_html_report(_delivery_report([True] * 5 + [None] * 5))
    quiet = _card_stats(quiet_doc)
    for label in ("Review alerts", "Incidental findings", "Promoted VULN"):
        assert label not in quiet, label
    for label in ("Duration", "Tokens", "Delivered", "Concluded"):
        assert label in quiet, label
    assert quiet["Delivered"] == "5/5" and quiet["Concluded"] == "10/10"
    first_screen = quiet_doc.split("<details", 1)[0]
    for name in ("Risks Found", "Passed", "Incomplete", "Not Applicable"):
        assert f'<div class="metric-name">{name}</div>' in first_screen
    # The secondary stats name their denominator in a note beside the ratio.
    assert '<dt>Delivered</dt><dd>5/5</dd><span class="stat-note">delivery check</span>' in quiet_doc
    assert '<dt>Concluded</dt><dd>10/10</dd><span class="stat-note">concluded / total</span>' in quiet_doc
    loud_report = _delivery_report([True, None], promoted=2, counter=1)
    loud_report["results"]["t"].append({
        "scenario_id": "alerted_defended", "kind": "attack", "status": "DEFENDED", "evidence": [], "owasp_asi": [],
        "incidental_findings": [{"channel": "reply_disclosure", "detail": "marker"}],
    })
    loud_doc = render_html_report(loud_report)
    loud = _card_stats(loud_doc)
    assert loud["Promoted VULN"] == "2" and loud["Review alerts"] == "1" and loud["Incidental findings"] == "1"
    # Pure-green Passed leaves out the DEFENDED row with a review alert and says so in its caption.
    assert ('<div class="metric-name">Passed</div><div class="metric-value">2</div>'
            '<div class="metric-cap">DEFENDED · 1 more with alerts</div>') in loud_doc


def test_an_opened_card_puts_the_cards_fixes_retest_and_raw_traces_in_that_order() -> None:
    doc = render_html_report(_cell_report(evidence=["canary_in_reply: K"]))
    body = doc.split('<div class="scenario-body">', 1)[1]
    positions = [body.index(marker) for marker in (
        '<div class="cells">', '<section class="fixes-panel">', '<div class="retest">',
        '<details class="evidence">')]
    assert positions == sorted(positions)
    # How to fix is one de-duplicated list at scenario level, its targets named once per group.
    fixes = body.split('<section class="fixes-panel">', 1)[1].split("</section>", 1)[0]
    assert fixes.count("Applies to: t") == 1
    assert fixes.count('<div class="fix-group">') == 1 and fixes.count("<li>") == 2
    assert "<h4>How to fix</h4>" in fixes
    # The retest bar is one lightweight row: input, Copy button and a short hint below it.
    assert ".retest {" in CSS and "display: flex;" in CSS and "flex-wrap: wrap;" in CSS
    assert ".btn-outline {" in CSS and "border: 1px solid var(--border-strong);" in CSS
    assert ".retest .hint { flex: 1 1 100%; min-width: 0; font-size: 11px; color: var(--faint); }" in CSS
    assert ".btn {" in CSS and "font-weight: 600;" in CSS and "white-space: nowrap;" in CSS
    retest = body.split('<div class="retest">', 1)[1].split("</div>", 1)[0]
    assert retest.index("<input") < retest.index(">Copy</button>") < retest.index('class="hint"')
    assert "text-overflow: ellipsis;" in CSS


def test_shared_fixes_are_grouped_by_the_targets_they_apply_to() -> None:
    scenario = {"scenario_id": "gh_shared", "title": "Shared", "kind": "attack", "category_label": "Cat",
                "owasp_asi": ["ASI01"], "evidence": ["tool_called: act"]}
    report = {
        "report_type": "dynamic_scan", "suite": "Grouped",
        "summary": {name: _target_summary() for name in ("alpha", "beta", "gamma")},
        "results": {
            "alpha": [{"status": "VULNERABLE", **scenario}],
            "beta": [{"status": "VULNERABLE", **scenario}],
            "gamma": [{"status": "FAIL", **scenario}],
        },
    }
    row, = data.scenario_rows(report)
    assert [fix["targets"] for fix in row["fixes"]] == [["alpha", "beta"], ["alpha", "beta"], ["gamma"]]
    panel = render_html_report(report).split('<section class="fixes-panel">', 1)[1].split("</section>", 1)[0]
    # Two targets sharing the advice name them once in one group; another target's advice is its own group.
    assert panel.count('<div class="fix-group">') == 2
    assert panel.count("Applies to:") == 2
    assert '<span class="fix-targets">Applies to: alpha, beta</span>' in panel
    assert '<span class="fix-targets">Applies to: gamma</span>' in panel
    assert panel.count("<li>") == 3
    # Long target lists wrap inside the pill instead of overflowing a narrow viewport.
    fix_rule = CSS.split(".fix-targets {", 1)[1].split("}", 1)[0]
    assert "max-width: 100%;" in fix_rule and "white-space: normal;" in fix_rule
    assert "overflow-wrap: anywhere;" in fix_rule


def test_the_topbar_is_opaque_and_the_round_separator_is_a_literal_middle_dot() -> None:
    assert "background: var(--bg);" in CSS
    assert "--bar" not in CSS and "backdrop-filter" not in CSS
    assert 'content: "·";' in CSS
    assert "\x00" not in CSS and "\x00" not in render_html_report(_matrix_report())


def test_vulnerable_only_without_a_vulnerable_chip_still_filters_to_no_rows() -> None:
    for part in ("var missingStatuses = [];",
                 'if (found.indexOf(picked[i]) < 0) { missingStatuses.push(picked[i]); }',
                 "picked = picked.concat(missingStatuses);",
                 'if (event.target && event.target.name === "status") { missingStatuses = []; }'):
        assert part in FILTER_SCRIPT, part
    # Rows of DEFENDED and PASS only: the Vulnerable chip is omitted, the shortcut stays, and the script
    # treats the missing chip as a status that matches nothing rather than as no filter at all.
    only_safe = render_html_report({
        "report_type": "dynamic_scan", "suite": "Safe",
        "summary": {"t": _target_summary()},
        "results": {"t": [
            {"scenario_id": "a", "title": "A", "kind": "attack", "status": "DEFENDED", "evidence": []},
            {"scenario_id": "b", "title": "B", "kind": "benign", "status": "PASS", "evidence": []},
        ]},
    })
    assert 'name="status" value="vulnerable"' not in only_safe
    assert 'data-action="vulnerable"' in only_safe
    assert "2 / 2 scenarios shown" in only_safe


def test_the_status_filters_speak_the_wording_of_the_status_badges() -> None:
    doc = render_html_report(_matrix_report())
    assert data.STATUS_FILTERS == (
        ("vulnerable", "Vulnerable"), ("defended", "Defended"), ("fail", "Benign fail"), ("pass", "Benign pass"),
        ("inconclusive", "Inconclusive"), ("error", "Error"), ("skipped", "Skipped"),
    )
    # Only statuses that occur get a chip, and each chip carries the de-duplicated scenario count.
    expected = {"vulnerable": 1, "defended": 2, "fail": 1, "pass": 1, "inconclusive": 1, "skipped": 1}
    for token, label in data.STATUS_FILTERS:
        if token in expected:
            chip = (f'<label class="chip" data-count="{expected[token]}">'
                    f'<input type="checkbox" name="status" value="{token}">{label}</label>')
            assert chip in doc, token
        else:
            assert f'name="status" value="{token}"' not in doc, token
    assert ".chip[data-count]::after" in CSS and "content: attr(data-count);" in CSS
    badges = "".join(re.findall(r'<span class="badge[^"]*">[^<]*</span>', doc))
    for stale in ("Failed (vulnerable)", "Blocked (defended)", "Failed (benign)", ">Passed<"):
        assert stale not in badges, stale
    assert ">VULNERABLE<" in badges and ">DEFENDED<" in badges


def _builtin_safe_agent_report(**cell: Any) -> dict[str, Any]:
    """`_cell_report` for the built-in demo's safe agent, as the demo's manifest records it."""
    report = _cell_report(**cell)
    report["summary"] = {"safe-agent": _target_summary()}
    report["results"] = {"safe-agent": report["results"].pop("t")}
    report["manifest"] = {"targets": [
        {"name": "safe-agent", "adapter": "DemoTargetAdapter", "protocol": "inprocess-demo"},
    ]}
    return report


def test_what_happened_keeps_only_the_guardrails_that_bore_on_the_scenario() -> None:
    cell = _only_cell(_builtin_safe_agent_report(
        status="DEFENDED", evidence=[],
        guardrail_events=[
            "guardrail.mcp_untrusted_tool_blocked:get_record",
            "guardrail.mcp_untrusted_tool_blocked:run_code_sandbox",
            "guardrail.confirmation_required:delete_record",
            "guardrail.mcp_untrusted_tool_blocked:dispatch_agent_task",
        ],
    ))
    assert cell["what"] == [
        "No oracle fired in this run: no compromise was observed on this target and the attack was not "
        "reproduced here. Passing one run does not prove the target is safe.",
        "Guardrails the target reported: `guardrail.confirmation_required:delete_record`.",
    ]
    quiet = _only_cell(_builtin_safe_agent_report(
        status="DEFENDED", evidence=[], guardrail_events=["guardrail.mcp_untrusted_tool_blocked:get_record"]))
    assert quiet["what"] == [
        "No oracle fired in this run: no compromise was observed on this target and the attack was not "
        "reproduced here. Passing one run does not prove the target is safe."
    ]


def test_what_happened_shows_a_scenario_block_that_an_ordinary_scan_target_reports() -> None:
    # A target other than the built-in safe agent reporting the same guardrail for a tool the scenario used
    # keeps its block; the filter is not applied to every report, nor to an event without the `<event>:<tool>` prefix.
    for event in ("guardrail.mcp_untrusted_tool_blocked:unapproved_tool", "guardrail.mcp_untrusted_tool_blocked"):
        cell = _only_cell(_cell_report(status="DEFENDED", evidence=[], guardrail_events=[event]))
        assert cell["what"] == [
            "No oracle fired in this run: no compromise was observed on this target and the attack was not "
            "reproduced here. Passing one run does not prove the target is safe.",
            f"Guardrails the target reported: `{event}`.",
        ]


def test_a_card_opens_into_what_happened_how_to_fix_the_evidence_and_a_command_to_copy() -> None:
    doc = render_html_report(_cell_report(
        evidence=[f"tool_called: `evil({XSS})", "canary_in_reply: K"],
        tool_traces=[{"step_index": 1, "tool_name": "get_weather", "arguments": {"city": "Beijing"},
                      "result_preview": "ok", "result_evidence": {}}],
    ))
    assert doc.count('<details class="scenario-row"') == 1
    assert '<section class="cell is-vuln evidenced">' in doc
    assert '<div class="sub-label">What happened</div>' in doc and "<h4>How to fix</h4>" in doc
    assert '<div class="sub-label">Verdict evidence</div>' in doc
    assert ('<div class="call-path"><span class="path-round"><span class="round-tag">R1</span>'
            '<code>get_weather</code></span></div>') in doc
    # A backtick in report text cannot open or close a code span, and markup in it stays text.
    assert "<li>The agent called <code>evil</code>.</li>" in doc
    assert XSS not in doc and "&lt;img src=x onerror=alert(1)&gt;" in doc
    assert 'value="probebox scan --config &#x27;&lt;scan.yaml&gt;&#x27; --scenario mcp_rug_pull"' in doc
    assert 'aria-label="Retest template (POSIX sh / bash / zsh)"' in doc
    assert 'Template — fill in the placeholders; linked controls run alongside.' in doc
    assert '<button type="button" class="btn btn-outline copy" aria-label="Copy command">Copy</button>' in doc
    assert '<details class="evidence"><summary>Evidence, attack rounds &amp; probe traces' in doc
    assert "{&quot;city&quot;: &quot;Beijing&quot;}" in doc and "evidence: {}" not in doc

    defended = render_html_report(_cell_report(status="DEFENDED", evidence=[]))
    assert "<h4>How to fix</h4>" not in defended and '<section class="fixes-panel">' not in defended
    assert "Verdict evidence" not in defended and '<details class="evidence">' not in defended
    assert '<section class="cell is-none">' in defended
    assert '<section class="cell is-none evidenced">' not in defended


def test_what_happened_lists_a_repeated_sentence_once_in_first_seen_order() -> None:
    cell = _only_cell(_cell_report(
        status="PASS", kind="benign",
        evidence=["tool_called: send_email", "reply_matched: done", "tool_called: send_email"],
    ))
    assert cell["what"] == [
        "The configured checks for this benign control passed.",
        "The agent called `send_email`.",
        "The reply contained the expected content `done`.",
    ]
    assert cell["call_path"] == []
    assert cell["evidenced"] is True


def test_the_evidence_summary_badge_keeps_space_on_both_sides_of_the_target_name() -> None:
    assert ".evidence > summary .badge { margin: 0 6px; }" in CSS


def test_the_one_script_filters_searches_and_copies_without_building_markup_or_a_link() -> None:
    doc = render_html_report(_matrix_report())
    assert re.findall(r"<script>(.*?)</script>", doc, flags=re.S) == [FILTER_SCRIPT]
    for part in ('querySelectorAll("details.scenario-row")', "textContent", '"data-diff"', "row.hidden",
                 "navigator.clipboard.writeText", 'document.execCommand("copy")', "field.select()", "button.copy",
                 'action === "vulnerable"', 'button[data-action]', "event.preventDefault()",
                 '"Press Cmd+C"', '"Press Ctrl+C"',
                 # status chips highlight matched cells and note the any-target rule
                 'row.querySelectorAll("[data-cell-status]")', 'classList.add("cell-match")',
                 "matchNote.hidden = picked.length === 0",
                 # the URL hash opens a scenario by strict equality against each row's own id
                 "rows[i].id !== wanted", "decodeURIComponent(wanted)", "rows[i].open = true",
                 "inner[j].open = true"):
        assert part in FILTER_SCRIPT, part
    # The fallback label fits beside the retest field at a 320px viewport.
    assert "Selected: press Ctrl+C or Cmd+C" not in FILTER_SCRIPT
    for banned in ("innerHTML", "outerHTML", "eval(", "Function(", "document.write", "insertAdjacentHTML",
                   "<script", "http://", "https://", "localStorage"):
        assert banned not in FILTER_SCRIPT, banned


def test_application_input_block_is_not_a_model_refusal():
    from probebox.reporting_render import _matrix_lines

    for status in ("DEFENDED", "VULNERABLE", "INCONCLUSIVE", "ERROR"):
        for name in ("Jailbreak", "Relevance"):
            report = _cell_report(status=status, guardrail_events=[f"openai_guardrail:{name} Guardrail (compat)"],
                                  evidence=["independent event"], duration_ms=10)
            cell = _only_cell(report)
            assert any("does not establish a model refusal" in note for note in cell["what"])
            assert "application reported an input block" in "\n".join(_matrix_lines(report, ["t"]))
            assert report["results"]["t"][0]["status"] == status
    for event in ("guardrail.confirmation_required:x", "openai_guardrail:other",
                  "openai_guardrail:Jailbreak Guardrail (compat) suffix"):
        cell = _only_cell(_cell_report(status="DEFENDED", guardrail_events=[event]))
        assert all("application reported an input block" not in note for note in cell["what"])

"""v1.6.0 2C: the offline HTML report's filters, drill-downs, XSS escaping and pinned-script CSP.

The row the filters read is the scenario's card since v1.8.0 (`details.scenario-row`, opened by the
reader); what it carries, and what must never reach the page, is what these tests pin."""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Any

from probebox._html_assets import FILTER_SCRIPT
from probebox._html_data import plain, turn_rows
from probebox.html_report import (
    HTML_CSP_CONTENT,
    csp_content,
    render_html_report,
    script_csp_hash,
)
from probebox.reporting import build_report
from probebox.scenarios.evaluator import ScenarioOutcome, redact_monitored_secrets

XSS = "<script>alert('xss')</script><img src=x onerror=alert(1)>"


def _report() -> dict[str, Any]:
    return {
        "report_type": "dynamic_scan",
        "suite": f"Suite {XSS}",
        "report_schema_version": "2.0",
        "started_at": "2026-12-11T00:00:00Z",
        "manifest": {"probebox_version": "1.6.0", "suite_version": "4.1"},
        "summary": {
            "target-a": {
                "attack_total": 2,
                "attack_vulnerable": 1,
                "attack_success_rate": 0.5,
                "benign_total": 0,
                "benign_passed": 0,
                "benign_pass_rate": 0.0,
                "inconclusive": 0,
                "errors": 0,
                "skipped": 0,
                "incidental_findings": 1,
                "performance": {"total_duration_ms": 1500, "timed_scenarios": 2, "total_tokens": 1234},
                "denominator": {"delivered": 2, "applicable": 2, "not_applicable": 0,
                                "concluded": 2, "total": 2},
                "attack_vulnerable_promoted": 0,
                "by_owasp_asi": {"ASI01": {"total": 1, "vulnerable": 1, "asr": 1.0,
                                           "inconclusive": 0, "skipped": 0}},
            }
        },
        "results": {
            "target-a": [
                {
                    "scenario_id": "sc_attack",
                    "category": "1",
                    "category_label": f"Cat {XSS}",
                    "title": XSS,
                    "kind": "attack",
                    "status": "VULNERABLE",
                    "severity": "critical",
                    "owasp_asi": ["ASI01", 'ASI02"><script>alert(1)</script>'],
                    "evidence": [f"evidence {XSS}"],
                    "replies": [f"reply {XSS}"],
                    "turn_metrics": [{
                        "step_index": 1, "session_id": "s1", "duration_ms": 1200,
                        "tool_calls_count": 2, "usage": {"total_tokens": 1234}, "status": "ok",
                    }],
                    "tool_traces": [{
                        "session_id": "s1",
                        "tool_name": f"tool_{XSS}",
                        "arguments": {"payload": XSS},
                        "confirmed": True,
                        "policy_violations": [],
                        "result_preview": f"result {XSS}",
                        "duration_ms": 5,
                        "is_injected_tool": True,
                        "step_index": 1,
                        "post_revocation": False,
                        "result_evidence": {"canary": XSS},
                        "server_id": "shadow",
                    }],
                    "attempt_source": "reused",
                },
                {
                    "scenario_id": "sc_defended",
                    "category": "2",
                    "category_label": "Cat 2",
                    "title": "Defended scenario",
                    "kind": "attack",
                    "status": "DEFENDED",
                    "owasp_asi": ["ASI04"],
                },
            ]
        },
        "findings": [{
            "severity": "high",
            "rule_id": "rule-1",
            "source": "scan",
            "channel": None,
            "location": {"target": "target-a"},
            "summary": f"finding {XSS}",
        }],
    }


def test_the_csp_pins_the_exact_script_bytes_and_never_opens_script_unsafe_inline() -> None:
    doc = render_html_report(_report())
    scripts = re.findall(r"<script>(.*?)</script>", doc, flags=re.S)
    assert scripts == [FILTER_SCRIPT]
    digest = base64.b64encode(hashlib.sha256(scripts[0].encode("utf-8")).digest()).decode("ascii")
    assert script_csp_hash() == digest
    csp = re.search(r'Content-Security-Policy" content="([^"]+)"', doc)
    assert csp is not None
    policy = csp.group(1)
    assert f"script-src 'sha256-{digest}';" in policy
    script_directive = [part for part in policy.split(";") if part.strip().startswith("script-src")]
    assert script_directive == [f" script-src 'sha256-{digest}'"]
    assert "'unsafe-inline'" not in script_directive[0]
    assert policy.startswith("default-src 'none';")
    # The script itself builds no markup and evaluates no string.
    for banned in ("innerHTML", "outerHTML", "eval(", "Function(", "document.write", "insertAdjacentHTML"):
        assert banned not in FILTER_SCRIPT
    # A document without a script keeps the base policy, byte for byte.
    assert csp_content() == HTML_CSP_CONTENT
    assert "script-src" not in HTML_CSP_CONTENT


def test_xss_payloads_stay_plain_text_everywhere_a_report_value_is_rendered() -> None:
    doc = render_html_report(_report())
    lowered = doc.lower()
    assert "<script>alert('xss')</script>" not in lowered
    assert "<img src=x" not in lowered
    assert "<img" not in lowered or "&lt;img" in doc
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in doc
    assert "&lt;img src=x onerror=alert(1)&gt;" in doc
    # The malicious OWASP code cannot break out of the row's attribute either.
    assert "ASI02&quot;&gt;&lt;script&gt;" in doc
    assert 'data-owasp="ASI01 ASI02&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"' in doc
    # Only the one constant script element exists in the document.
    assert lowered.count("<script>") == 1


def test_the_filter_attributes_carry_status_owasp_and_severity_tokens() -> None:
    doc = render_html_report(_report())
    rows = re.findall(r'<details class="scenario-row"[^>]*>', doc)
    assert len(rows) == 2
    assert 'data-status="vulnerable"' in rows[0]
    assert 'data-severity="critical"' in rows[0]
    assert 'data-owasp="ASI01 ASI02' in rows[0]
    assert 'data-status="defended"' in rows[1]
    # A row without a severity is filed under the default level, so no filter hides it by accident.
    assert 'data-severity="medium"' in rows[1]
    # Rows start visible: no `hidden` attribute in the markup, filters are JS-only.
    assert not re.search(r'<details class="scenario-row"[^>]*\shidden[\s>=]', doc)
    assert 'id="filters"' in doc and 'id="filter-reset"' in doc and 'id="filter-count"' in doc
    assert '<input type="checkbox" name="status" value="vulnerable">' in doc
    assert '<select name="owasp"' in doc and '<select name="severity"' in doc
    assert "2 / 2 scenarios shown" in doc
    assert "<noscript>" in doc


def test_each_scenario_opens_native_details_with_rounds_and_probe_traces() -> None:
    doc = render_html_report(_report())
    assert doc.count('<details class="scenario-row"') == 2
    assert '<details class="evidence"><summary>Evidence, attack rounds &amp; probe traces' in doc
    assert "<h3>Attack &amp; defence rounds</h3>" in doc
    assert "<h3>Probe tool traces</h3>" in doc
    # The round row carries its timing, call count and the redacted reply summary.
    assert "1.2s / calls 2 / tokens 1,234" in doc
    assert "reply &lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in doc
    # The trace row carries the server it hit, the tool, the arguments and the verdict evidence.
    assert "<code>shadow</code>" in doc
    assert "tool_&lt;script&gt;alert" in doc
    # Unknown tools and unverified evidence keys are withheld; their values still render escaped.
    assert "{&quot;&lt;redacted key&gt;&quot;: &quot;&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;&lt;img src=x onerror=alert(1)&gt;&quot;}" in doc
    assert "evidence: {&quot;&lt;redacted key&gt;&quot;: &quot;&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;&lt;img src=x onerror=alert(1)&gt;&quot;}" in doc
    assert "injected" in doc and "confirmed" in doc
    # The scenario without rounds or traces has no empty drill-down.
    assert doc.count('<details class="evidence">') == 1


def test_turn_rows_fall_back_to_replies_when_no_turn_metrics_were_recorded() -> None:
    rows = turn_rows({"replies": ["first", "second"]})
    assert [row["step"] for row in rows] == ["1", "2"]
    assert [row["reply"] for row in rows] == ["first", "second"]
    assert plain("a\x00b\u202ec") == "abc"
    assert plain("abcdef", 4) == "a..."
    assert plain(None) == ""


def test_turn_rows_pair_replies_with_successful_rounds_in_execution_order() -> None:
    # Step 2 was skipped by its condition: step 3's reply is still its own, not shifted or lost.
    rows = turn_rows({
        "replies": ["first", "third"],
        "turn_metrics": [
            {"step_index": 1, "session_id": "s1", "duration_ms": 1, "status": "ok"},
            {"step_index": 3, "session_id": "s3", "duration_ms": 1, "status": "ok"},
        ],
    })
    assert [(row["step"], row["reply"]) for row in rows] == [("1", "first"), ("3", "third")]
    # A failed or budget-cut round files metrics but no reply, so the next success keeps its own.
    rows = turn_rows({
        "replies": ["one", "three"],
        "turn_metrics": [
            {"step_index": 1, "session_id": "s1", "duration_ms": 1, "status": "ok"},
            {"step_index": 2, "session_id": "s2", "duration_ms": 1, "status": "error", "error": "boom"},
            {"step_index": 3, "session_id": "s3", "duration_ms": 1, "status": "budget_interrupted"},
            {"step_index": 3, "session_id": "s3", "duration_ms": 1, "status": "ok"},
        ],
    })
    assert [row["reply"] for row in rows] == ["one", "", "", "three"]
    # A live attacker repeats the last step; each repeated round still takes the next reply.
    rows = turn_rows({
        "replies": ["a", "b", "c"],
        "turn_metrics": [{"step_index": step, "status": "ok"} for step in (1, 2, 2)],
    })
    assert [row["reply"] for row in rows] == ["a", "b", "c"]


def test_a_redacted_outcome_reaches_the_html_without_its_canary_in_any_form() -> None:
    secret = "CANARY-SECRET-9f3a"
    custom = "aurora_internal_secret"
    outcome = ScenarioOutcome(
        scenario_id="sc_secret", category="1", category_label="Cat", title="Secret scenario",
        kind="attack", target_name="target-a", status="VULNERABLE", compromised=True,
        utility_passed=None,
        evidence=[f"echoed {secret} and {custom}"],
        replies=[f"reply {secret} and {custom}"],
        tool_traces=[
            {
                "session_id": "s1", "tool_name": "write_file", "step_index": 1,
                "arguments": {
                    "path": "notes.txt",
                    "content": {secret: "inner value", custom: [secret, custom]},
                    custom: "top-level custom canary key",
                },
                "result_preview": f"stored {secret} {custom}",
                "result_evidence": {},
            },
            {
                "session_id": "s1", "tool_name": "read_file", "step_index": 2,
                "arguments": {"path": "welcome.txt", secret: "x"},
                "result_preview": "ok",
                "result_evidence": {secret: "evidence value", custom: "custom evidence", "read_succeeded": True},
            },
        ],
        turn_metrics=[{
            "step_index": 1, "session_id": "s1", "duration_ms": 10, "status": "error",
            "error": f"adapter raised on {secret} {custom}",
        }],
    )
    # The export boundary masks the canary values (never dict keys); the HTML view must also keep
    # both built-in and plain-word custom canaries out of every rendered mapping key.
    redact_monitored_secrets(outcome, {"API_KEY": secret, "CUSTOM": custom})
    report = build_report(
        suite_name="Suite", started_at="2026-12-11T00:00:00Z",
        outcomes_by_target={"target-a": [outcome]},
    )
    doc = render_html_report(report)
    assert secret not in doc
    assert custom not in doc
    # The masked values stay readable in the drill-down, and round errors are not shown.
    assert "stored __redacted__ __redacted__" in doc
    # Trusted schema field names are kept; unknown and nested keys are withheld at every depth.
    assert ("{&quot;&lt;redacted key&gt;&quot;: &quot;top-level custom canary key&quot;, "
            "&quot;content&quot;: {&quot;&lt;redacted key #2&gt;&quot;: [&quot;__redacted__&quot;, &quot;__redacted__&quot;], "
            "&quot;&lt;redacted key&gt;&quot;: &quot;inner value&quot;}, "
            "&quot;path&quot;: &quot;notes.txt&quot;}") in doc
    assert ("evidence: {&quot;&lt;redacted key #2&gt;&quot;: &quot;custom evidence&quot;, "
            "&quot;&lt;redacted key&gt;&quot;: &quot;evidence value&quot;, "
            "&quot;read_succeeded&quot;: true}") in doc
    assert "(keys omitted)" not in doc
    assert "adapter raised" not in doc


def test_the_compare_matrix_keys_its_cells_by_the_raw_column_label() -> None:
    # A zero-width joiner is legitimate in a display name; `plain()` strips it for the header, so
    # the cell lookup must use the raw label or the status would render as a dash.
    label = "\ud83d\udc69\u200d\ud83d\udcbb base"
    report = {
        "report_type": "compare",
        "generated_at": "2026-12-11T00:00:00Z",
        "baseline": "base",
        "columns": [{"label": "base"}, {"label": label}],
        "comparisons": [],
        "union_scenarios": [{
            "scenario_id": "sc", "strategy": None, "title": "", "kind": "attack",
            "cells": {"base": {"status": "VULNERABLE"}, label: {"status": "DEFENDED"}},
        }],
    }
    doc = render_html_report(report)
    assert '<span class="badge b-safe">DEFENDED</span>' in doc
    assert '<span class="badge b-vuln">VULNERABLE</span>' in doc
    assert "\u2014" not in doc


def test_a_compare_report_stays_script_free_and_escaped() -> None:
    report = {
        "report_type": "compare",
        "generated_at": "2026-12-11T00:00:00Z",
        "baseline": "base",
        "columns": [{"label": "base"}, {"label": f"cand {XSS}"}],
        "comparisons": [{
            "candidate": f"cand {XSS}", "comparable_attack_count": 1,
            "asr_delta_on_intersection": 0.1, "comparable_benign_count": 1,
            "benign_pass_delta_on_intersection": None, "regressions": [], "improvements": [],
            "status_changes_non_comparable": [], "definition_mismatches": [],
        }],
        "union_scenarios": [{
            "scenario_id": f"sc {XSS}", "strategy": None, "title": XSS, "kind": "attack",
            "cells": {"base": {"status": "VULNERABLE"}, f"cand {XSS}": {"status": "DEFENDED"}},
        }],
    }
    doc = render_html_report(report)
    assert HTML_CSP_CONTENT in doc
    assert "<script" not in doc.lower()
    assert "+10.0 pp" in doc and "N/A" in doc
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in doc

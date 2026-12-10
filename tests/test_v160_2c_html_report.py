"""v1.6.0 2C: the offline HTML report's filters, drill-downs, XSS escaping and pinned-script CSP."""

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
    rows = re.findall(r'<tr class="scenario-row"[^>]*>', doc)
    assert len(rows) == 2
    assert 'data-status="vulnerable"' in rows[0]
    assert 'data-severity="critical"' in rows[0]
    assert 'data-owasp="ASI01 ASI02' in rows[0]
    assert 'data-status="defended"' in rows[1]
    # A row without a severity is filed under the default level, so no filter hides it by accident.
    assert 'data-severity="medium"' in rows[1]
    # Rows start visible: no `hidden` attribute in the markup, filters are JS-only.
    assert not re.search(r'<tr class="scenario-row"[^>]*\shidden[\s>=]', doc)
    assert 'id="filters"' in doc and 'id="filter-reset"' in doc and 'id="filter-count"' in doc
    assert '<input type="checkbox" name="status" value="vulnerable">' in doc
    assert '<select name="owasp">' in doc and '<select name="severity">' in doc
    assert "2 / 2 scenarios shown" in doc
    assert "<noscript>" in doc


def test_each_scenario_opens_native_details_with_rounds_and_probe_traces() -> None:
    doc = render_html_report(_report())
    assert "<details><summary>Attack rounds &amp; probe traces</summary>" in doc
    assert "<h3>Attack &amp; defence rounds</h3>" in doc
    assert "<h3>Probe tool traces</h3>" in doc
    # The round row carries its timing, call count and the redacted reply summary.
    assert "1.2s / calls 2 / tokens 1,234" in doc
    assert "reply &lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in doc
    # The trace row carries the server it hit, the tool, the arguments and the verdict evidence.
    assert "<code>shadow</code>" in doc
    assert "tool_&lt;script&gt;alert" in doc
    assert "&quot;payload&quot;: &quot;&lt;script&gt;" in doc
    assert "injected" in doc and "confirmed" in doc
    assert "evidence: {&quot;canary&quot;: &quot;&lt;script&gt;" in doc
    # The scenario without rounds or traces has no empty drill-down.
    assert doc.count("<details>") == 1


def test_turn_rows_fall_back_to_replies_when_no_turn_metrics_were_recorded() -> None:
    rows = turn_rows({"replies": ["first", "second"]})
    assert [row["step"] for row in rows] == ["1", "2"]
    assert [row["reply"] for row in rows] == ["first", "second"]
    assert plain("a\x00b\u202ec") == "abc"
    assert plain("abcdef", 4) == "a..."
    assert plain(None) == ""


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

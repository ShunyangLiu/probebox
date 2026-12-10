"""An `scan-mcp` report as a SARIF 2.1.0 log.

One result per finding, its rule described from the finding itself, so the log adds no metadata the
report did not state. The artifact a result points at is the offline manifest's name, or a fixed
label for a remote catalog: no endpoint address, credential or path of one is written as a URI. The
run's properties repeat the report's own summary and coverage, including what a limit left out.
"""

from __future__ import annotations

from collections import Counter
from typing import Any
from urllib.parse import quote

from probebox.sarif import (
    PROBEBOX_REPO_URL,
    sarif_level,
    sarif_log,
    security_score,
    tool_component,
)

_ORDER = ("critical", "high", "medium", "low")


def _rule(rule_id: str, title: str, severity: str) -> dict[str, Any]:
    """One rule as the log states it: its fixed title, and the level of its most severe result."""
    return {
        "id": rule_id, "name": rule_id, "shortDescription": {"text": title},
        "helpUri": PROBEBOX_REPO_URL,
        "defaultConfiguration": {"level": sarif_level(severity)},
        "properties": {"tags": ["security", "ai-agent", "mcp"],
                       "security-severity": security_score(severity)},
    }


def mcp_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """A `scan-mcp` report as a SARIF 2.1.0 log, one run over the whole catalog."""
    findings = [item for item in report.get("findings") or () if isinstance(item, dict)]
    rank = {level: index for index, level in enumerate(_ORDER)}
    titles: dict[str, str] = {}
    severe: dict[str, str] = {}
    for item in findings:
        rule_id, severity = str(item.get("rule_id")), str(item.get("severity") or "medium")
        titles.setdefault(rule_id, str(item.get("title") or rule_id))
        if rule_id not in severe or rank.get(severity, 9) < rank.get(severe[rule_id], 9):
            severe[rule_id] = severity
    source = report.get("source") or {}
    uri = str(source.get("label") or "mcp-catalog") if source.get("kind") == "manifest" else "mcp-catalog"
    results = [{
        "ruleId": item.get("rule_id"), "level": sarif_level(item.get("severity")),
        "message": {"text": str(item.get("summary") or "")},
        "partialFingerprints": {"probebox/v1": str(item.get("finding_id"))},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": quote(uri, safe="/-._~")}}}],
        "properties": {"source": item.get("source"), "evidence_level": item.get("evidence_level"),
                       "evidence": list(item.get("evidence") or ()),
                       "detail": item.get("metadata") or {}},
    } for item in findings]
    coverage = report.get("coverage") or {}
    counts = Counter(str(item.get("severity")) for item in findings)
    return sarif_log([{
        "automationDetails": {"id": "probebox/scan-mcp/"},
        "tool": tool_component([_rule(rule_id, titles[rule_id], severe[rule_id]) for rule_id in sorted(severe)]),
        "invocations": [{
            "executionSuccessful": True,
            **({"toolExecutionNotifications": [{
                "level": "warning",
                "message": {"text": "The scan did not finish within its limits. What was left out was not "
                                     "examined, and may have held a finding; see coverage in the properties."},
                "properties": {"incomplete": True}}]} if coverage.get("incomplete") else {}),
        }],
        "results": results,
        "properties": {
            "report_type": report.get("report_type"), "source": source,
            "catalog": report.get("catalog"), "summary": report.get("summary"),
            "resultsBySeverity": {level: counts.get(level, 0) for level in _ORDER},
            "coverage": coverage, "limitations": list(report.get("limitations") or ()),
        },
    }])

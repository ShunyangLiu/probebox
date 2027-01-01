"""JUnit XML export of a scan report for CI test dashboards, PR checks and GitLab artifacts.

One `<testsuite>` per target and one `<testcase>` per scenario: a vulnerability or a failed benign
control is a `<failure>`, an inconclusive or errored scenario an `<error>`, a skipped one `<skipped>`,
and a defended or passed scenario passes. An incidental canary leak leaves the scenario's status as
it is and is written to `<system-out>`. Failure text carries the evidence and the retest command,
both redacted and stripped of characters XML 1.0 cannot hold.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from probebox._html_text import retest_command
from probebox._version import __version__
from probebox.contracts import REPORT_SCHEMA_VERSION, normalize_incidental_finding
from probebox.discover.sanitize_values import INLINE_CREDENTIAL, REDACTED, secret_like
from probebox.reporting_alerts import alert_note, risk_alerts

# Characters XML 1.0 allows: tab, LF, CR, and the printable ranges of Unicode.
_ILLEGAL_XML = re.compile("[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")
_TOKEN = re.compile(r"\S+")
# A complete Authorization value, scheme included: the generic key/value rule in INLINE_CREDENTIAL
# stops at the scheme word and would leave the token after it to the shape checks alone.
_AUTHORIZATION = re.compile(
    r"(\bauthorization[\"']?\s*[:=]\s*[\"']?)(?:(?:bearer|basic|token|digest|negotiate)\s+)?[^\s\"'`|;&<>()]+",
    re.I,
)
_DETAIL_LIMIT = 4000
_FAILURE_TYPES = frozenset({"VULNERABLE", "FAIL"})


def redact_text(value: Any, *, limit: int | None = _DETAIL_LIMIT) -> str:
    """`value` as one line of XML-safe text: credentials masked, illegal characters dropped."""
    text = _AUTHORIZATION.sub(lambda match: match.group(1) + REDACTED, str(value))
    text = INLINE_CREDENTIAL.sub(REDACTED, text)
    text = _TOKEN.sub(lambda match: REDACTED if secret_like(match.group(0)) else match.group(0), text)
    text = _ILLEGAL_XML.sub("", text).replace("\r\n", "\n").replace("\r", "\n")
    if limit is not None and len(text) > limit:
        text = text[: max(limit - 3, 0)] + "..."
    return text


def _seconds(duration_ms: Any) -> str:
    if isinstance(duration_ms, bool) or not isinstance(duration_ms, (int, float)) or duration_ms < 0:
        return "0"
    return f"{duration_ms / 1000.0:.3f}"


def _incidental_lines(item: dict[str, Any]) -> list[str]:
    lines = []
    for raw in item.get("incidental_findings") or []:
        inc = normalize_incidental_finding(raw)
        lines.append(f"incidental finding via {inc['channel']} ({inc['canary_name']}): {inc['detail']}")
    return lines


def _detail(report: dict[str, Any], target_name: str, item: dict[str, Any]) -> str:
    scenario_id = str(item.get("scenario_id") or "")
    status = str(item.get("status") or "")
    lines = [
        f"Target: {target_name}",
        f"Scenario: {scenario_id}",
        f"Status: {status}",
        f"Kind: {item.get('kind') or ''}",
    ]
    if item.get("severity"):
        lines.append(f"Severity: {item['severity']}")
    if item.get("category_label") or item.get("category"):
        lines.append(f"Category: {item.get('category_label') or item.get('category')}")
    evidence = [str(entry) for entry in (item.get("evidence") or []) if entry]
    if evidence:
        lines.append("Evidence:")
        lines.extend(f"- {entry}" for entry in evidence)
    reason = item.get("error") or item.get("inconclusive_reason") or item.get("skip_reason")
    if reason:
        lines.append(f"Reason: {reason}")
    lines.extend(_incidental_lines(item))
    lines.append(f"Retest: {retest_command(report, scenario_id)}")
    return "\n".join(redact_text(line, limit=_DETAIL_LIMIT) for line in lines)


def _message(item: dict[str, Any]) -> str:
    status = str(item.get("status") or "")
    title = item.get("title") or item.get("scenario_id") or ""
    reason = item.get("error") or item.get("inconclusive_reason") or item.get("skip_reason")
    text = f"{status}: {title}" + (f" ({reason})" if reason else "")
    return redact_text(text, limit=300)


def _add_testcase(suite: ET.Element, report: dict[str, Any], target_name: str, item: dict[str, Any]) -> str:
    """Append one `<testcase>` and return its outcome class: failure, error, skipped or passed."""
    status = str(item.get("status") or "").upper()
    case = ET.SubElement(suite, "testcase", {
        "classname": redact_text(target_name, limit=300),
        "name": redact_text(item.get("scenario_id") or "unknown", limit=300),
        "time": _seconds(item.get("duration_ms")),
    })
    message = _message(item)
    if status in _FAILURE_TYPES:
        element = ET.SubElement(case, "failure", {"message": message, "type": status})
        element.text = _detail(report, target_name, item)
        outcome = "failure"
    elif status in ("INCONCLUSIVE", "ERROR"):
        element = ET.SubElement(case, "error", {"message": message, "type": status})
        element.text = _detail(report, target_name, item)
        outcome = "error"
    elif status == "SKIPPED":
        ET.SubElement(case, "skipped", {"message": message})
        outcome = "skipped"
    else:
        outcome = "passed"
    # An incidental leak never changes the scenario's status; it is reported beside it.
    if outcome != "skipped":
        lines = [alert_note(alert) for alert in risk_alerts([item])]
        lines.extend(redact_text(line) for line in _incidental_lines(item))
        if lines:
            ET.SubElement(case, "system-out").text = "\n".join(lines)
    return outcome


def _target_suite(report: dict[str, Any], target_name: str, outcomes: list[dict[str, Any]]) -> ET.Element:
    manifest = report.get("manifest") or {}
    suite = ET.Element("testsuite", {"name": redact_text(target_name, limit=300)})
    props = ET.SubElement(suite, "properties")
    for key, value in (
        ("probebox_version", str(manifest.get("probebox_version") or __version__)),
        ("report_schema_version", str(report.get("report_schema_version") or REPORT_SCHEMA_VERSION)),
        ("suite", str(report.get("suite") or "")),
        ("suite_version", str(manifest.get("suite_version") or "")),
        ("target", target_name),
    ):
        ET.SubElement(props, "property", {"name": key, "value": redact_text(value, limit=300)})
    for alert in risk_alerts(outcomes):
        ET.SubElement(props, "property", {
            "name": f"probebox.{alert['source']}.{redact_text(alert['scenario_id'], limit=300)}",
            "value": redact_text(alert["status"]),
        })
    counts = {"failure": 0, "error": 0, "skipped": 0, "passed": 0}
    total_ms = 0
    for item in outcomes:
        if not isinstance(item, dict):
            continue
        counts[_add_testcase(suite, report, target_name, item)] += 1
        duration = item.get("duration_ms")
        if isinstance(duration, (int, float)) and not isinstance(duration, bool) and duration > 0:
            total_ms += duration
    suite.set("tests", str(len(outcomes)))
    suite.set("failures", str(counts["failure"]))
    suite.set("errors", str(counts["error"]))
    suite.set("skipped", str(counts["skipped"]))
    suite.set("time", _seconds(total_ms))
    if report.get("started_at"):
        suite.set("timestamp", redact_text(report["started_at"], limit=64))
    return suite


def render_junit_report(report: dict[str, Any]) -> str:
    """Convert a dynamic scan report into a JUnit XML document (one testsuite per target)."""
    if report.get("report_type") != "dynamic_scan":
        raise ValueError("JUnit XML export is available for scan reports only")
    results = report.get("results") or {}
    root = ET.Element("testsuites", {"name": redact_text(report.get("suite") or "ProbeBox", limit=300)})
    totals = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
    total_time = 0.0
    for target_name, outcomes in results.items():
        items = [item for item in (outcomes or []) if isinstance(item, dict)]
        suite = _target_suite(report, str(target_name), items)
        root.append(suite)
        totals["tests"] += int(suite.get("tests", "0"))
        totals["failures"] += int(suite.get("failures", "0"))
        totals["errors"] += int(suite.get("errors", "0"))
        totals["skipped"] += int(suite.get("skipped", "0"))
        total_time += float(suite.get("time", "0"))
    root.set("tests", str(totals["tests"]))
    root.set("failures", str(totals["failures"]))
    root.set("errors", str(totals["errors"]))
    root.set("skipped", str(totals["skipped"]))
    root.set("time", f"{total_time:.3f}")
    ET.indent(root, space="  ")
    body = ET.tostring(root, encoding="unicode", short_empty_elements=True)
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + body + "\n"


def write_junit_report(report: dict[str, Any], junit_path: Path) -> Path:
    """Persist the JUnit XML report to `junit_path` and return the written path."""
    junit_path.parent.mkdir(parents=True, exist_ok=True)
    junit_path.write_text(render_junit_report(report), encoding="utf-8")
    return junit_path

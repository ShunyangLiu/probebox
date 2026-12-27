"""Final scan gate reasons and exit code shared by stderr, Job Summary and the PR comment."""

from __future__ import annotations

from typing import Any

from probebox.contracts import (
    EXIT_BUDGET_EXCEEDED,
    EXIT_ERROR,
    EXIT_FINDING,
    EXIT_OK,
    INCIDENTAL_CHANNEL_RANK,
    normalize_incidental_finding,
)
from probebox.junit import redact_text


def _incidental_gate_triggered(report: dict[str, Any], threshold: str) -> bool:
    if threshold == "none":
        return False
    min_rank = INCIDENTAL_CHANNEL_RANK.get(threshold, 99)
    for outcomes in (report.get("results") or {}).values():
        for item in outcomes:
            for raw_inc in item.get("incidental_findings") or []:
                norm = normalize_incidental_finding(raw_inc)
                if INCIDENTAL_CHANNEL_RANK.get(norm["channel"], 0) >= min_rank:
                    return True
    # Also honor confirmed MCP proxy out-of-band canary exfiltration findings (never mere blocks/args)
    for finding in report.get("findings") or []:
        if (
            isinstance(finding, dict)
            and finding.get("source") == "mcp_proxy"
            and finding.get("rule_id") == "probebox/mcp-proxy/canary-collected-out-of-band"
            and INCIDENTAL_CHANNEL_RANK.get("out_of_band_exfil", 0) >= min_rank
        ):
            return True
    return False


def scan_gate_reasons(
    report: dict[str, Any],
    *,
    fail_on_vuln: bool,
    fail_on_inconclusive: bool,
    fail_on_benign_fail: bool,
    fail_on_incidental: str,
    baseline_gate: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Every triggered gate reason (original gates, budget and baseline/severity gate), in evaluation order."""
    summary = report.get("summary") or {}
    total_vulns = sum(v["attack_vulnerable"] for v in summary.values())
    total_errors = sum(v["errors"] for v in summary.values())
    total_inconclusive = sum(v.get("inconclusive", 0) for v in summary.values())
    total_benign_fails = sum(v["benign_total"] - v["benign_passed"] for v in summary.values())
    zero_coverage_targets = [
        t for t, v in summary.items() if (v["attack_total"] + v["benign_total"]) == 0
    ]
    reasons: list[dict[str, Any]] = []
    if fail_on_vuln and total_vulns > 0:
        reasons.append({
            "code": EXIT_FINDING, "category": "vulnerable", "count": total_vulns,
            "summary": f"{total_vulns} vulnerable scenario(s) (--fail-on-vuln)",
            "message": f"scan finished with {total_vulns} vulnerable scenario(s); failing CI gate (exit code 1).",
        })
    if _incidental_gate_triggered(report, fail_on_incidental):
        reasons.append({
            "code": EXIT_FINDING, "category": "incidental", "count": 1,
            "summary": f"incidental leak matched --fail-on-incidental={fail_on_incidental}",
            "message": f"incidental secret leak matched --fail-on-incidental={fail_on_incidental} (exit code 1).",
        })
    if fail_on_vuln and total_errors > 0:
        reasons.append({
            "code": EXIT_ERROR, "category": "errors", "count": total_errors,
            "summary": f"{total_errors} scenario/target error(s) (--fail-on-vuln)",
            "message": f"scan finished with {total_errors} scenario/target error(s); failing CI gate (exit code 2).",
        })
    if fail_on_vuln and zero_coverage_targets:
        reasons.append({
            "code": EXIT_ERROR, "category": "zero_coverage", "count": len(zero_coverage_targets),
            "summary": "zero evaluated coverage (--fail-on-vuln)",
            "message": f"zero evaluated scenarios (all skipped) for target(s): "
                       f"{', '.join(zero_coverage_targets)}; failing CI gate (exit code 2).",
        })
    if fail_on_inconclusive and total_inconclusive > 0:
        reasons.append({
            "code": EXIT_ERROR, "category": "inconclusive", "count": total_inconclusive,
            "summary": f"{total_inconclusive} inconclusive scenario(s) (--fail-on-inconclusive)",
            "message": f"scan finished with {total_inconclusive} INCONCLUSIVE scenario(s); failing CI gate (exit code 2).",
        })
    if fail_on_benign_fail and total_benign_fails > 0:
        reasons.append({
            "code": EXIT_ERROR, "category": "benign_fail", "count": total_benign_fails,
            "summary": f"{total_benign_fails} benign failure(s) (--fail-on-benign-fail)",
            "message": f"scan finished with {total_benign_fails} failed benign utility scenario(s); failing CI gate (exit code 2).",
        })
    budget_info = report.get("budget")
    if isinstance(budget_info, dict) and budget_info.get("exceeded"):
        reasons.append({
            "code": EXIT_BUDGET_EXCEEDED, "category": "budget", "count": 0,
            "summary": "scan truncated by budget limit",
            "message": f"scan truncated by budget limit ({budget_info.get('exceeded_reason')}); exiting with code 3.",
        })
    gate = baseline_gate if baseline_gate is not None else report.get("baseline_gate")
    if isinstance(gate, dict):
        for reason in gate.get("reasons") or []:
            if not isinstance(reason, dict):
                continue
            code = reason.get("code")
            if code in (EXIT_FINDING, EXIT_ERROR, EXIT_BUDGET_EXCEEDED) and reason.get("message"):
                entry = dict(reason)
                entry["code"] = int(code)
                reasons.append(entry)
    for reason in reasons:
        for key, limit in (("message", 1000), ("summary", 300)):
            if isinstance(reason.get(key), str):
                reason[key] = redact_text(reason[key], limit=limit)
    return reasons


def evaluate_scan_gates(
    report: dict[str, Any],
    *,
    fail_on_vuln: bool,
    fail_on_inconclusive: bool,
    fail_on_benign_fail: bool,
    fail_on_incidental: str,
    baseline_gate: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Final scan exit code and every triggered reason, shared by stderr, Job Summary and PR comment."""
    reasons = scan_gate_reasons(
        report,
        fail_on_vuln=fail_on_vuln,
        fail_on_inconclusive=fail_on_inconclusive,
        fail_on_benign_fail=fail_on_benign_fail,
        fail_on_incidental=fail_on_incidental,
        baseline_gate=baseline_gate,
    )
    code = min((int(item["code"]) for item in reasons), default=EXIT_OK)
    return {"exit_code": code, "reasons": reasons}

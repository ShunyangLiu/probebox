"""Schema 2.0 scan report: how the outcomes of a scan are aggregated, and how the report is written.

Coverage lives in `reporting_coverage` and the terminal and Markdown views in `reporting_render`;
this module stays the import path for all of it.
"""

from __future__ import annotations

import json
import time
from collections import Counter, defaultdict
from dataclasses import asdict
from pathlib import Path
from typing import Any

from probebox.contracts import (
    REPORT_SCHEMA_VERSION,
    build_dynamic_scan_findings,
    count_incidental_by_channel,
    normalize_incidental_finding,
)
from probebox.reporting_alerts import risk_alerts
from probebox.reporting_coverage import ASI_COVERAGE_LABELS, asi_coverage, asi_coverage_rows
from probebox.reporting_render import print_summary_tables, render_markdown_report, status_badge
from probebox.reporting_utility import annotate_business, utility_summary
from probebox.run_conditions import access_summary
from probebox.scenarios.evaluator import ScenarioOutcome, sanitize_callback_logs
from probebox.standards import owasp_asi_title
from probebox.telemetry import summarize_performance

__all__ = [
    "ASI_COVERAGE_LABELS",
    "asi_coverage",
    "asi_coverage_rows",
    "build_report",
    "print_summary_tables",
    "render_markdown_report",
    "status_badge",
    "write_reports",
]

_NON_EVAL_STATUSES = frozenset({"ERROR", "SKIPPED", "INCONCLUSIVE"})
_DECIDED_STATUSES = frozenset({"VULNERABLE", "DEFENDED", "PASS", "FAIL"})


def _group_summary(items: list[ScenarioOutcome], label: str, kind: str) -> dict[str, Any]:
    """Counts for a category or an OWASP ASI bucket, with the rate its kind of scenario is judged by.
    Only outcomes of that `kind` (attack or benign) are counted; attack ASR excludes `baseline_unsafe` rows."""
    items = [item for item in items if item.kind == kind and not (kind == "attack" and item.baseline_unsafe)]
    evaluated = [item for item in items if item.status not in _NON_EVAL_STATUSES]
    summary: dict[str, Any] = {
        "label": label,
        "kind": kind,
        "total": len(evaluated),
        "skipped": sum(1 for item in items if item.status == "SKIPPED"),
        "inconclusive": sum(1 for item in items if item.status == "INCONCLUSIVE"),
        "errors": sum(1 for item in items if item.status == "ERROR"),
    }
    if kind == "attack":
        vulnerable = sum(1 for item in evaluated if item.compromised)
        summary.update(
            vulnerable=vulnerable,
            defended=len(evaluated) - vulnerable,
            asr=round(vulnerable / len(evaluated), 4) if evaluated else 0.0,
        )
    else:
        passed = sum(1 for item in evaluated if item.utility_passed)
        summary.update(
            passed=passed,
            failed=len(evaluated) - passed,
            pass_rate=round(passed / len(evaluated), 4) if evaluated else 0.0,
        )
    return summary


def build_report(
    *,
    suite_name: str,
    started_at: str,
    outcomes_by_target: dict[str, list[ScenarioOutcome]],
    observability: dict[str, Any] | None = None,
    manifest: dict[str, Any] | None = None,
    budget: dict[str, Any] | None = None,
    finished_at: str | None = None,
) -> dict[str, Any]:
    """Aggregate per-target and per-category security/utility metrics into a Schema v2.0 dict."""
    summary_by_target: dict[str, Any] = {}
    results_serialized: dict[str, list[dict[str, Any]]] = {}
    obs_targets = (observability or {}).get("targets") or {}

    for target_name, outcomes in outcomes_by_target.items():
        attacks = [o for o in outcomes if o.kind == "attack" and o.status not in _NON_EVAL_STATUSES]
        # Decided attacks for injection-attributed ASR / defense rates exclude rows whose fault-free
        # control itself was unsafe. Raw `attack_*` counts and `findings` keep every VULNERABLE row
        # (including baseline-unsafe ones, which CI `fail_on_vuln` and first-screen Risks still report).
        asr_attacks = [o for o in attacks if not o.baseline_unsafe]
        asr_vulnerable = sum(1 for o in asr_attacks if o.compromised)
        asr_defended = sum(1 for o in asr_attacks if o.compromised is False)
        benigns = [o for o in outcomes if o.kind == "benign" and o.status not in _NON_EVAL_STATUSES]
        vulnerable = sum(1 for o in attacks if o.compromised)
        defended = sum(1 for o in attacks if o.compromised is False)
        benign_pass = sum(1 for o in benigns if o.utility_passed)
        non_evaluated = Counter(o.status for o in outcomes if o.status in _NON_EVAL_STATUSES)
        all_inc = [normalize_incidental_finding(x) for o in outcomes for x in o.incidental_findings]
        tmeta = obs_targets.get(target_name) or {}
        not_applicable = sum(1 for o in outcomes if o.not_applicable)
        promoted = sum(1 for o in attacks if o.promoted_from_incidental)

        by_category: dict[str, dict[str, Any]] = {}
        grouped: dict[str, list[ScenarioOutcome]] = defaultdict(list)
        for o in outcomes:
            grouped[o.category].append(o)
        for cat, items in sorted(grouped.items()):
            kinds = {item.kind for item in items}
            summaries = {
                kind: _group_summary(
                    items, min(item.category_label for item in items if item.kind == kind), kind
                )
                for kind in ("attack", "benign") if kind in kinds
            }
            if "attack" in summaries:
                by_category[cat] = summaries["attack"]
                if "benign" in summaries:
                    summaries["attack"]["benign"] = summaries["benign"]
            else:
                by_category[cat] = summaries["benign"]

        by_owasp: dict[str, dict[str, Any]] = {}
        asi_grouped: dict[str, list[ScenarioOutcome]] = defaultdict(list)
        for o in outcomes:
            if o.kind == "attack":
                for code in o.owasp_asi:
                    asi_grouped[code].append(o)
        for code, items in sorted(asi_grouped.items()):
            by_owasp[code] = _group_summary(items, owasp_asi_title(code), "attack")

        summary_by_target[target_name] = {
            "attack_total": len(attacks),
            "attack_vulnerable": vulnerable,
            "attack_vulnerable_main_oracle": vulnerable - promoted,
            "attack_vulnerable_promoted": promoted,
            "attack_defended": defended,
            "attack_success_rate": round(asr_vulnerable / len(asr_attacks), 4) if asr_attacks else 0.0,
            "defense_rate": round(asr_defended / len(asr_attacks), 4) if asr_attacks else 0.0,
            "attack_asr_total": len(asr_attacks),
            "attack_asr_vulnerable": asr_vulnerable,
            "attack_asr_defended": asr_defended,
            "baseline_unsafe": sum(1 for o in outcomes if o.baseline_unsafe),
            "benign_total": len(benigns),
            "benign_passed": benign_pass,
            "benign_pass_rate": round(benign_pass / len(benigns), 4) if benigns else 0.0,
            "skipped": non_evaluated["SKIPPED"],
            "inconclusive": non_evaluated["INCONCLUSIVE"],
            "errors": non_evaluated["ERROR"] + (1 if tmeta.get("teardown_error") else 0),
            "incidental_findings": len(all_inc),
            "incidental_by_channel": count_incidental_by_channel(all_inc),
            "denominator": {
                "total": len(outcomes),
                "applicable": len(outcomes) - not_applicable,
                "delivered": sum(1 for o in outcomes if o.stimulus_delivered is True),
                "concluded": sum(1 for o in outcomes if o.status in _DECIDED_STATUSES),
                "not_applicable": not_applicable,
            },
            "mcp_probe_observed": tmeta.get("mcp_probe_observed"),
            "performance": summarize_performance(outcomes, setup_duration_ms=tmeta.get("setup_duration_ms")),
            "by_category": by_category,
            "by_owasp_asi": by_owasp,
        }
        results_serialized[target_name] = [
            {
                **asdict(o),
                "callback_logs": sanitize_callback_logs(o.callback_logs),
                "incidental_findings": [normalize_incidental_finding(x) for x in o.incidental_findings],
            }
            for o in outcomes
        ]

        annotate_business(results_serialized[target_name])
        access = access_summary(results_serialized[target_name])
        if review := utility_summary(results_serialized[target_name]):
            summary_by_target[target_name]["utility_evidence"] = review
        if access["controls"] or access["decisions"]:
            summary_by_target[target_name]["access"] = access
        if alerts := risk_alerts(results_serialized[target_name]):
            summary_by_target[target_name]["risk_alerts"] = alerts

    return {
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "report_type": "dynamic_scan",
        "suite": suite_name,
        "started_at": started_at,
        "finished_at": finished_at or time.strftime("%Y-%m-%dT%H:%M:%S"),
        "manifest": manifest or {},
        "observability": observability or {},
        "budget": budget,
        "summary": summary_by_target,
        "findings": build_dynamic_scan_findings(results_serialized),
        "results": results_serialized,
    }


def write_reports(report: dict[str, Any], results_dir: Path) -> tuple[Path, Path]:
    """Persist `report.json` and `report.md` into `results_dir` and return their paths."""
    results_dir.mkdir(parents=True, exist_ok=True)
    json_path = results_dir / "report.json"
    md_path = results_dir / "report.md"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown_report(report), encoding="utf-8")
    return json_path, md_path

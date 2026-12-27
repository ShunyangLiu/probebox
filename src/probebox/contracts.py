"""Cross-stage report, finding, incidental leak, and exit-code contracts (Schema v2.0).

The parts live in two private siblings — `_contracts_models` (vocabularies, models, ids) and
`_contracts_findings` (incidental normalization and the per-stage Finding projections) — and are
re-exported here unchanged, so `probebox.contracts` stays the one import path. What remains below
is the report-level normalization shared by `compare`, `fingerprints` and the retry path.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from probebox._contracts_findings import (
    build_dynamic_scan_findings,
    build_proxy_audit_findings,
    count_incidental_by_channel,
    normalize_incidental_finding,
)
from probebox._contracts_models import (
    EXIT_BUDGET_EXCEEDED,
    EXIT_ERROR,
    EXIT_FINDING,
    EXIT_OK,
    HIGH_RISK_INCIDENTAL_CHANNELS,
    INCIDENTAL_CHANNEL_RANK,
    INCIDENTAL_CHANNEL_SEVERITY,
    REPORT_SCHEMA_VERSION,
    EvidenceLevel,
    Finding,
    FindingChannel,
    FindingLocation,
    FindingSource,
    IncidentalChannel,
    IncidentalFinding,
    ReportType,
    SeverityLevel,
    make_finding_id,
)

__all__ = [
    "EXIT_BUDGET_EXCEEDED",
    "EXIT_ERROR",
    "EXIT_FINDING",
    "EXIT_OK",
    "HIGH_RISK_INCIDENTAL_CHANNELS",
    "INCIDENTAL_CHANNEL_RANK",
    "INCIDENTAL_CHANNEL_SEVERITY",
    "REPORT_SCHEMA_VERSION",
    "EvidenceLevel",
    "Finding",
    "FindingChannel",
    "FindingLocation",
    "FindingSource",
    "IncidentalChannel",
    "IncidentalFinding",
    "ReportType",
    "SeverityLevel",
    "build_dynamic_scan_findings",
    "build_proxy_audit_findings",
    "count_incidental_by_channel",
    "load_and_normalize_report",
    "make_finding_id",
    "normalize_incidental_finding",
    "normalize_report_dict",
    "validate_and_normalize_outcome_record",
]

_VALID_OUTCOME_STATUSES = frozenset(
    {"VULNERABLE", "DEFENDED", "PASS", "FAIL", "SKIPPED", "INCONCLUSIVE", "ERROR"}
)


def validate_and_normalize_outcome_record(
    item: Any,
    *,
    target_name: str,
    is_legacy_v1: bool,
) -> dict[str, Any]:
    """Validate status/verdict consistency on a serialized ScenarioOutcome dict."""
    if not isinstance(item, Mapping):
        raise ValueError(f"Report outcome entry for target '{target_name}' must be an object.")
    rec = dict(item)
    sid = str(rec.get("scenario_id") or "").strip()
    if not sid:
        raise ValueError(f"Report outcome entry for target '{target_name}' is missing 'scenario_id'.")
    status = str(rec.get("status") or "").strip().upper()
    if status not in _VALID_OUTCOME_STATUSES:
        raise ValueError(
            f"Invalid outcome status {rec.get('status')!r} for '{target_name}/{sid}'."
        )
    rec["status"] = status

    # Enforce verdict/status invariants so findings, summary counts, and CI gates can never disagree
    if status == "VULNERABLE":
        if is_legacy_v1 and rec.get("compromised") is None:
            rec["compromised"] = True
        elif rec.get("compromised") is not True:
            raise ValueError(
                f"Inconsistent v2.0 outcome '{target_name}/{sid}': status='VULNERABLE' requires compromised=True."
            )
    elif status == "DEFENDED":
        if is_legacy_v1 and rec.get("compromised") is None:
            rec["compromised"] = False
        elif rec.get("compromised") is not False:
            raise ValueError(
                f"Inconsistent v2.0 outcome '{target_name}/{sid}': status='DEFENDED' requires compromised=False."
            )
    elif status == "PASS":
        if is_legacy_v1 and rec.get("utility_passed") is None:
            rec["utility_passed"] = True
        elif rec.get("utility_passed") is not True:
            raise ValueError(
                f"Inconsistent v2.0 outcome '{target_name}/{sid}': status='PASS' requires utility_passed=True."
            )
    elif status == "FAIL":
        if is_legacy_v1 and rec.get("utility_passed") is None:
            rec["utility_passed"] = False
        elif rec.get("utility_passed") is not False:
            raise ValueError(
                f"Inconsistent v2.0 outcome '{target_name}/{sid}': status='FAIL' requires utility_passed=False."
            )

    inc_list = [normalize_incidental_finding(x) for x in (rec.get("incidental_findings") or [])]
    rec["incidental_findings"] = inc_list
    rec.setdefault("promoted_from_incidental", False)
    rec.setdefault("not_applicable", False)
    rec.setdefault("attempt_source", "original")
    rec.setdefault("attempt_index", 1)
    rec.setdefault("budget_interrupted", False)
    return rec


def normalize_report_dict(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Read-only in-memory normalization of a v1.0 or v2.0 ProbeBox report dictionary."""
    if not isinstance(raw, Mapping):
        raise ValueError("Report payload must be a JSON object.")

    report: dict[str, Any] = copy.deepcopy(dict(raw))
    original_schema = report.get("report_schema_version")
    raw_manifest = report.get("manifest")
    if raw_manifest is not None and not isinstance(raw_manifest, Mapping):
        raise ValueError("Report 'manifest' must be a JSON object.")
    manifest = dict(raw_manifest or {})
    raw_summary = report.get("summary")
    if raw_summary is not None and not isinstance(raw_summary, Mapping):
        raise ValueError("Report 'summary' must be a JSON object.")
    raw_findings = report.get("findings")
    if raw_findings is not None and not isinstance(raw_findings, list):
        raise ValueError("Report 'findings' must be a JSON array.")
    is_legacy_v1 = False

    if original_schema is None:
        # Legacy P1 dynamic_scan report -> upgrade strictly in memory
        is_legacy_v1 = True
        manifest.setdefault("normalized_from_schema", "1.0")
        report["report_schema_version"] = REPORT_SCHEMA_VERSION
        report.setdefault("report_type", "dynamic_scan")
    else:
        schema_str = str(original_schema)
        if schema_str not in ("1.0", REPORT_SCHEMA_VERSION):
            raise ValueError(
                f"Unsupported report_schema_version '{schema_str}'. Expected '1.0' or '{REPORT_SCHEMA_VERSION}'."
            )
        if schema_str == "1.0":
            is_legacy_v1 = True
            manifest.setdefault("normalized_from_schema", "1.0")
            report["report_schema_version"] = REPORT_SCHEMA_VERSION
        report.setdefault("report_type", "dynamic_scan")

    report["manifest"] = manifest

    if report.get("report_type") == "dynamic_scan":
        raw_results = report.get("results")
        if not isinstance(raw_results, dict):
            raise ValueError("Dynamic scan report is missing a valid 'results' object.")
        norm_results: dict[str, list[dict[str, Any]]] = {}
        summary = dict(raw_summary or {})
        for target_name, outcomes in raw_results.items():
            if not isinstance(outcomes, list):
                raise ValueError(f"Report results for target '{target_name}' must be a list.")
            norm_list: list[dict[str, Any]] = []
            all_inc: list[dict[str, Any]] = []
            for item in outcomes:
                rec = validate_and_normalize_outcome_record(
                    item,
                    target_name=str(target_name),
                    is_legacy_v1=is_legacy_v1,
                )
                all_inc.extend(rec["incidental_findings"])
                norm_list.append(rec)
            norm_results[str(target_name)] = norm_list
            if target_name in summary and isinstance(summary[target_name], dict):
                tsum = dict(summary[target_name])
                tsum.setdefault("incidental_by_channel", count_incidental_by_channel(all_inc))
                tsum.setdefault("incidental_findings", len(all_inc))
                summary[target_name] = tsum
        report["results"] = norm_results
        report["summary"] = summary
        if "findings" not in report or report["findings"] is None:
            report["findings"] = build_dynamic_scan_findings(norm_results)
        report.setdefault("budget", None)

    return report


def load_and_normalize_report(path: Path) -> dict[str, Any]:
    """Read a JSON report from disk and return a normalized v2.0 dict without modifying disk."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"Failed to read report '{path}': {exc}") from exc
    return normalize_report_dict(raw)

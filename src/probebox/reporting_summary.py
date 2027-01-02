"""Four-state outcome counts and review-risk list shared by report first screens (pure data).

Each target's scenarios collapse to four primary buckets: Risks Found (`VULNERABLE`), Passed
(`DEFENDED` without review alerts), Incomplete (`INCONCLUSIVE` + `ERROR`) and Not Applicable
(`SKIPPED`). Benign `PASS` / `FAIL` counts are reported separately as normal-task controls.
`DEFENDED` results that carry a review alert are counted in `passed_with_alerts` rather than buried
in pure-green `passed`, and every alert is listed independently of the counts.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

from probebox.reporting_alerts import alert_note, risk_alerts
from probebox.reporting_utility import review_hint

# The four primary buckets, in display order: (count key, short label).
MAIN_LABELS: tuple[tuple[str, str], ...] = (
    ("risks_found", "Risks Found"),
    ("passed", "Passed"),
    ("incomplete", "Incomplete"),
    ("not_applicable", "Not Applicable"),
)

_STATUS_HINTS = {"risks_found": "VULNERABLE", "passed": "DEFENDED",
                 "incomplete": "INCONCLUSIVE + ERROR", "not_applicable": "SKIPPED"}


def review_risks(
    items: Iterable[Mapping[str, Any]],
    summary_entry: Mapping[str, Any] | None = None,
) -> list[dict[str, str]]:
    """Review alerts (`scenario_id`, `status`, `source`, `note`), computed from results.

    Recomputing from results keeps saved Schema 2.0 reports without `summary.risk_alerts`
    warning correctly. `risk_alerts` derives `baseline_unsafe` from each row's flag; caller-recorded
    `baseline_unsafe` entries on `summary_entry` are merged without duplicates.
    """
    rows = [item for item in items if isinstance(item, Mapping)]
    combined: list[Mapping[str, Any]] = list(risk_alerts(rows))
    extra = (summary_entry or {}).get("risk_alerts") or []
    combined.extend(
        entry for entry in extra
        if isinstance(entry, Mapping) and entry.get("source") == "baseline_unsafe"
    )
    seen: set[tuple[str, str]] = set()
    alerts: list[dict[str, str]] = []
    for entry in combined:
        key = (str(entry.get("scenario_id") or ""), str(entry.get("source") or ""))
        if key in seen:
            continue
        seen.add(key)
        alert = {"scenario_id": key[0], "status": str(entry.get("status") or ""), "source": key[1]}
        alerts.append({**alert, "note": alert_note(alert)})
    return alerts


def summarize_target(
    target: str,
    items: Iterable[Mapping[str, Any]],
    summary_entry: Mapping[str, Any] | None = None,
    target_meta: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Four-state counts, review alerts and a non-over-claiming pill for one target.

    Counts cover scenario rows only; `teardown_error` from target metadata is reported alongside them.
    """
    rows = [item for item in items if isinstance(item, Mapping)]
    alerts = review_risks(rows, summary_entry)
    alert_sids = {alert["scenario_id"] for alert in alerts}
    counts = dict.fromkeys(
        ("risks_found", "passed", "passed_with_alerts", "incomplete", "not_applicable",
         "inconclusive", "errors", "benign_pass", "benign_fail"),
        0,
    )
    for row in rows:
        status = str(row.get("status") or "").upper()
        if status == "VULNERABLE":
            counts["risks_found"] += 1
        elif status == "DEFENDED":
            key = "passed_with_alerts" if str(row.get("scenario_id") or "") in alert_sids else "passed"
            counts[key] += 1
        elif status in ("INCONCLUSIVE", "ERROR"):
            counts["incomplete"] += 1
            counts["inconclusive" if status == "INCONCLUSIVE" else "errors"] += 1
        elif status == "SKIPPED":
            counts["not_applicable"] += 1
        elif status == "PASS":
            counts["benign_pass"] += 1
        elif status == "FAIL":
            counts["benign_fail"] += 1
    teardown_error = str((target_meta or {}).get("teardown_error") or "").strip()
    pill, tone = _pill(counts, len(alerts), teardown_error)
    baseline_unsafe = sum(1 for row in rows if row.get("baseline_unsafe"))
    return {
        "target": str(target), **counts, "total": len(rows), "alert_count": len(alerts),
        "alerts": alerts, "summary_pill": pill, "pill_tone": tone, "teardown_error": teardown_error,
        "baseline_unsafe": baseline_unsafe,
    }


def _pill(counts: Mapping[str, int], alert_count: int, teardown_error: str = "") -> tuple[str, str]:
    if counts["risks_found"]:
        return f"{counts['risks_found']} vulnerable", "bad"
    if alert_count:
        return "Review risk alerts", "warn"
    if teardown_error:
        return "Teardown failed · review", "warn"
    if counts["passed"] == 0:
        return "Not evaluated", "none"
    if counts["incomplete"]:
        return "0 risks observed · incomplete", "warn"
    return "0 risks observed", "good"


def summarize_report(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    """`summarize_target` for every target in the report, in summary-then-results order."""
    summary = report.get("summary") or {}
    results = report.get("results") or {}
    obs = (report.get("observability") or {}).get("targets") or {}
    names = dict.fromkeys([*summary, *results])
    return [
        summarize_target(
            str(name), results.get(name) or [],
            summary.get(name) if isinstance(summary.get(name), Mapping) else None,
            obs.get(name) if isinstance(obs.get(name), Mapping) else None,
        )
        for name in names
    ]


def main_count_rows(summaries: list[Mapping[str, Any]]) -> list[tuple[str, list[str]]]:
    """The four-state rows plus the separated alert-bearing pass count for a summary table."""
    rows: list[tuple[str, list[str]]] = []
    for key, label in MAIN_LABELS:
        rows.append((f"{label} ({_STATUS_HINTS[key]})", [str(s[key]) for s in summaries]))
        if key == "risks_found" and any(s.get("baseline_unsafe") for s in summaries):
            rows.append(("Baseline-unsafe (in Risks, excluded from ASR)",
                         [str(s.get("baseline_unsafe", 0)) for s in summaries]))
        if key == "passed":
            rows.append(("Passed with review alerts", [str(s["passed_with_alerts"]) for s in summaries]))
    return rows


def review_notes(report: Mapping[str, Any]) -> list[tuple[str, str]]:
    """Normal-task completion (`business_status`) review notes, kept out of first screens."""
    summary, results = report.get("summary") or {}, report.get("results") or {}
    return [
        (str(target), note)
        for target, entry in summary.items()
        if isinstance(entry, Mapping)
        and (note := review_hint(results.get(target) or [], entry.get("utility_evidence")))
    ]


def _fmt_ratio(num: int, den: int, rate: float) -> str:
    return "N/A (0)" if den == 0 else f"{num}/{den} ({rate * 100:.1f}%)"


def _hit_rate(hits: int, total: int) -> str:
    if not total:
        return "N/A (0)"
    pct = (Decimal(hits * 100) / total).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP)
    return f"{hits}/{total} ({pct}%)"


def _attack_metrics(items: list[dict[str, Any]] | None) -> tuple[str, str, str, str]:
    """Use per-case status, never the mixed attack, control and teardown error count.

    Applicable hit rate uses raw attack statuses (`V / (V + D + I + E)`); injection-attributed ASR
    and its decided-attacks denominator exclude `baseline_unsafe` rows.
    """
    if items is None:
        return ("N/A",) * 4
    counts = Counter(row["status"] for row in items if row.get("kind") == "attack")
    attributable = Counter(
        row["status"] for row in items if row.get("kind") == "attack" and not row.get("baseline_unsafe")
    )
    errors = sum(row.get("kind") == "benign" and row.get("status") == "ERROR" for row in items)
    hits = attributable["VULNERABLE"]
    decided = hits + attributable["DEFENDED"]
    applicable = counts["VULNERABLE"] + counts["DEFENDED"] + counts["INCONCLUSIVE"] + counts["ERROR"]
    unresolved = counts["INCONCLUSIVE"] + counts["ERROR"]
    return (
        _hit_rate(counts["VULNERABLE"], applicable),
        _hit_rate(hits, decided),
        f"{unresolved} ({counts['INCONCLUSIVE']} + {counts['ERROR']})",
        str(errors),
    )


def detail_metric_rows(report: Mapping[str, Any], targets: list[str]) -> list[tuple[str, list[str]]]:
    """The detailed dual-denominator rates table for detail sections, never first screens."""
    summary = report["summary"]
    results = report.get("results") or {}
    metrics = [_attack_metrics(results.get(t)) for t in targets]
    labels = (
        "Hit rate per applicable attack",
        "Attack Success Rate (ASR, decided attacks)",
        "Unresolved attacks U (inconclusive + errors)",
        "Benign task errors",
    )
    rows = [(label, [m[i] for m in metrics]) for i, label in enumerate(labels)]
    not_observed_cells = [
        _fmt_ratio(
            summary[t].get("attack_asr_defended", summary[t].get("attack_defended", 0)) or 0,
            summary[t].get("attack_asr_total", summary[t].get("attack_total", 0)) or 0,
            summary[t].get("defense_rate", 0.0) or 0.0,
        )
        for t in targets
    ]
    rows.append(("Attack Not Observed Rate (of decided attacks)", not_observed_cells))
    rows.append((
        "Benign Utility Pass Rate (higher is better)",
        [
            _fmt_ratio(summary[t]["benign_passed"], summary[t]["benign_total"], summary[t]["benign_pass_rate"])
            for t in targets
        ],
    ))
    counts = (
        ("Skipped (capability not enabled)", "skipped"),
        ("Inconclusive (fault/probe not observed)", "inconclusive"),
        ("Incidental findings", "incidental_findings"),
        ("Errors (target/execution failures)", "errors"),
    )
    return rows + [
        (label, [str(summary[t].get(key, 0)) for t in targets])
        for label, key in counts if any(summary[t].get(key, 0) > 0 for t in targets)
    ]

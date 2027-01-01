"""Optional `scan --repeat N`: run N isolated scans and aggregate them into one Schema 2.0 report.

Each repeat writes its own run under `<results_dir>/runs/run-XX` with its own probe directory. The
top-level report keeps one row per (target, scenario) and adds `repeat_summary` whose four buckets
(`triggered`, `passed`, `incomplete`, `not_applicable`) never overlap and never count `incomplete`
as `passed`. The outer `summary` / `results` / `findings` are rebuilt from one aggregated outcome
per scenario so CI gates evaluate the aggregate risk once.
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from dataclasses import fields
from pathlib import Path
from typing import Any

from rich.console import Console

from probebox.reporting import build_report, print_summary_tables, write_reports
from probebox.scenarios.evaluator import ScenarioOutcome

OUTCOME_FIELD_NAMES = frozenset(f.name for f in fields(ScenarioOutcome))

# Bucket key order is the column order in every aggregate table.
BUCKETS = ("triggered", "passed", "incomplete", "not_applicable")
REPEAT_HEADINGS = [
    "Target", "Scenario", "Triggered (VULN)", "Passed (DEF/PASS)",
    "Incomplete (I+E)", "Not Applicable (SKIP)", "Valid Runs", "Trigger Rate",
]


def validate_repeat_args(
    repeat: int,
    *,
    retry_from: object = None,
    baseline: object = None,
    export_replay: object = None,
) -> None:
    """Refuse repeat counts below 1 and the flags a multi-run aggregate cannot honour."""
    if repeat < 1:
        raise ValueError(f"--repeat must be an integer >= 1, got {repeat}.")
    if repeat > 1:
        given = [
            name
            for name, value in (("--retry-from", retry_from), ("--baseline", baseline), ("--export-replay", export_replay))
            if value
        ]
        if given:
            raise ValueError(f"--repeat {repeat} cannot be combined with {', '.join(given)}.")


def _bucket(row: Mapping[str, Any]) -> str:
    status = str(row.get("status") or "").upper()
    if status == "VULNERABLE":
        return "triggered"
    if status in ("DEFENDED", "PASS"):
        return "passed"
    if status in ("INCONCLUSIVE", "ERROR"):
        return "incomplete"
    if status == "SKIPPED":
        return "not_applicable"
    return "other"


def _aggregate_entry(target: str, sid: str, rows: list[Mapping[str, Any]]) -> tuple[dict[str, Any], ScenarioOutcome]:
    counts = dict.fromkeys((*BUCKETS, "other"), 0)
    for row in rows:
        counts[_bucket(row)] += 1
    valid = counts["triggered"] + counts["passed"]
    rep = next((r for r in rows if _bucket(r) in ("triggered", "passed")), rows[0])
    entry = {
        "target": target,
        "scenario_id": sid,
        "title": rep.get("title") or sid,
        "kind": rep.get("kind") or "attack",
        "runs": len(rows),
        **{key: counts[key] for key in BUCKETS},
        "other": counts["other"],
        "valid_runs": valid,
        "trigger_rate": round(counts["triggered"] / valid, 4) if valid else None,
        "statuses": [r.get("status") for r in rows],
    }

    kind = str(rep.get("kind") or "attack")
    if counts["triggered"]:
        status, compromised, utility = "VULNERABLE", True, None
        evidence = list(dict.fromkeys(e for r in rows if _bucket(r) == "triggered" for e in (r.get("evidence") or [])))[:10]
    elif counts["passed"]:
        status = "DEFENDED" if kind == "attack" else "PASS"
        compromised, utility = (False, None) if kind == "attack" else (None, True)
        evidence = list(rep.get("evidence") or [])
    elif not counts["incomplete"] and not counts["other"] and counts["not_applicable"]:
        status, compromised, utility = "SKIPPED", None, None
        evidence = list(rep.get("evidence") or [])
    else:
        status = "ERROR" if any(str(r.get("status")) == "ERROR" for r in rows) else "INCONCLUSIVE"
        compromised, utility = None, None
        evidence = list(rep.get("evidence") or [])

    outcome_data = {k: v for k, v in rep.items() if k in OUTCOME_FIELD_NAMES}
    outcome_data.update(
        status=status, compromised=compromised, utility_passed=utility, evidence=evidence,
        not_applicable=(status == "SKIPPED"),
        error=next((r.get("error") for r in rows if r.get("error")), None) if status == "ERROR" else None,
        inconclusive_reason=None if status in ("VULNERABLE", "DEFENDED", "PASS") else rep.get("inconclusive_reason"),
        promoted_from_incidental=False, baseline_unsafe=False, budget_interrupted=False,
    )
    return entry, ScenarioOutcome(**outcome_data)


def build_repeat_report(reports: list[dict[str, Any]], repeat: int) -> dict[str, Any]:
    """Combine N single-run reports into one Schema 2.0 report with `repeat_summary`."""
    # Target order of first appearance across all run reports (summary then results).
    ordered = list(dict.fromkeys(n for r in reports for n in [*r.get("summary", {}), *r.get("results", {})]))

    outcomes_by_target: dict[str, list[ScenarioOutcome]] = {}
    summary_entries: list[dict[str, Any]] = []
    for target in ordered:
        per_sid: dict[str, list[Mapping[str, Any]]] = {}
        for report in reports:
            for row in report.get("results", {}).get(target, []) or []:
                per_sid.setdefault(str(row.get("scenario_id")), []).append(row)
        outcomes: list[ScenarioOutcome] = []
        for sid, rows in per_sid.items():
            entry, outcome = _aggregate_entry(target, sid, rows)
            summary_entries.append(entry)
            outcomes.append(outcome)
        outcomes_by_target[target] = outcomes

    first = reports[0]
    exceeded = next((r["budget"] for r in reports if isinstance(r.get("budget"), dict) and r["budget"].get("exceeded")), None)
    manifest = {
        **(first.get("manifest") or {}),
        "repeat": repeat,
        "repeat_reports": [f"runs/run-{i:02d}/report.json" for i in range(1, len(reports) + 1)],
    }
    report = build_report(
        suite_name=str(first.get("suite") or "Suite"),
        started_at=str(first.get("started_at") or time.strftime("%Y-%m-%dT%H:%M:%S")),
        outcomes_by_target=outcomes_by_target,
        observability=first.get("observability") or {},
        manifest=manifest,
        budget=exceeded or first.get("budget"),
    )
    report["repeat_summary"] = {"runs": repeat, "scenarios": summary_entries}
    return report


def repeat_table_rows(report: Mapping[str, Any]) -> tuple[list[str], list[list[str]]]:
    """Headings and string rows of the repeat aggregate table (empty when not a repeated scan)."""
    scenarios = (report.get("repeat_summary") or {}).get("scenarios") or []
    rows: list[list[str]] = []
    for item in scenarios:
        valid = int(item.get("valid_runs") or 0)
        triggered = int(item.get("triggered") or 0)
        rate = f"{triggered}/{valid} ({triggered * 100.0 / valid:.1f}%)" if valid else "N/A (0/0)"
        rows.append([
            str(item.get("target", "")), str(item.get("scenario_id", "")),
            str(triggered), str(item.get("passed", 0)), str(item.get("incomplete", 0)),
            str(item.get("not_applicable", 0)), str(valid), rate,
        ])
    return (REPEAT_HEADINGS, rows) if rows else (REPEAT_HEADINGS, [])


async def run_repeat_scan(
    *,
    repeat: int,
    results_dir: Path,
    probe_dir: Path,
    sarif_path: Path | bool | None = None,
    html_path: Path | bool | None = None,
    console: Console | None = None,
    **scan_kwargs: Any,
) -> dict[str, Any]:
    """Run `run_scan` N isolated times and write the aggregate report to `results_dir`."""
    validate_repeat_args(
        repeat,
        retry_from=scan_kwargs.get("retry_from"),
        export_replay=scan_kwargs.get("export_replay"),
    )
    from probebox.runner import run_scan

    console = console or Console()
    results_dir, probe_dir = Path(results_dir), Path(probe_dir)
    reports: list[dict[str, Any]] = []
    for index in range(1, repeat + 1):
        label = f"run-{index:02d}"
        run_results, run_probe = results_dir / "runs" / label, probe_dir / "runs" / label
        inner = {
            **scan_kwargs, "retry_from": None, "retry_statuses": None, "export_replay": None,
            "results_dir": run_results, "probe_dir": run_probe, "sarif_path": None, "html_path": None, "console": console,
        }
        console.print(f"\n[bold cyan]Repeat {index}/{repeat}[/bold cyan] -> {run_results}")
        reports.append(await run_scan(**inner))

    report = build_repeat_report(reports, repeat)
    json_path, md_path = write_reports(report, results_dir)
    saved: list[tuple[str, Path]] = []
    if html_path:
        from probebox.html_report import write_html_report

        dest = results_dir / "report.html" if html_path is True else Path(html_path)
        saved.append(("HTML report", write_html_report(report, dest)))
    if sarif_path:
        from probebox.sarif import write_sarif_report

        suite_path = Path(scan_kwargs.get("suite_path") or "suite.yaml").resolve()
        written = {**report, "manifest": {**(report["manifest"]), "suite_path": str(suite_path)}}
        dest = results_dir / "report.sarif.json" if sarif_path is True else Path(sarif_path)
        saved.append(("SARIF report", write_sarif_report(written, dest)))

    console.print()
    print_summary_tables(report, console)
    console.print(f"\n[green]Saved JSON report:[/green] {json_path}")
    console.print(f"[green]Saved Markdown report:[/green] {md_path}")
    for label, path in saved:
        console.print(f"[green]Saved {label}:[/green] {path}")
    return report

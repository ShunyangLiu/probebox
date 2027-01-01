"""Optional `scan --repeat N`: run N isolated scans and aggregate them into one Schema 2.0 report.

Each repeat writes `<results_dir>/runs/run-XX` with its own probe directory. The top-level report keeps
one row per (target, scenario) and adds `repeat_summary` with four disjoint buckets (`triggered`,
`passed`, `incomplete`, `not_applicable`) that never count `incomplete` as `passed`; benign `FAIL` also
stays out of `passed` and yields an aggregate `FAIL` row. Outer `summary` / `results` / `findings` are
rebuilt so CI gates judge aggregate risk once while keeping per-round inconclusive, benign-fail,
incidental and target teardown-error signals (deduplicated per scenario, finding or target).
"""

from __future__ import annotations

import json
import time
from collections.abc import Mapping
from dataclasses import fields
from pathlib import Path
from typing import Any

from rich.console import Console

from probebox.contracts import normalize_incidental_finding
from probebox.reporting import build_report, print_summary_tables, write_reports
from probebox.runner_concurrency import path_in_world
from probebox.scenarios.evaluator import ScenarioOutcome

OUTCOME_FIELD_NAMES = frozenset(f.name for f in fields(ScenarioOutcome))
BUCKETS = ("triggered", "passed", "incomplete", "not_applicable")
REPEAT_HEADINGS = [
    "Target", "Scenario", "Triggered (VULN)", "Passed (DEF/PASS)",
    "Incomplete (I+E)", "Not Applicable (SKIP)", "Valid Runs", "Trigger Rate", "Benign FAIL"]


def validate_repeat_args(
    repeat: int, *, retry_from: object = None, baseline: object = None,
    export_replay: object = None, budget: object = None,
) -> None:
    """Refuse repeat counts below 1 and the flags/budgets a multi-run aggregate cannot honour."""
    if repeat < 1:
        raise ValueError(f"--repeat must be an integer >= 1, got {repeat}.")
    if repeat > 1:
        given = [n for n, v in (("--retry-from", retry_from), ("--baseline", baseline), ("--export-replay", export_replay)) if v]
        if given:
            raise ValueError(f"--repeat {repeat} cannot be combined with {', '.join(given)}.")
        if budget is not None and (not hasattr(budget, "has_any_limit") or budget.has_any_limit()):
            raise ValueError(
                f"--repeat {repeat} cannot be combined with scan budget limits "
                "(--max-requests/--max-tokens/--max-cost-usd/--max-duration etc.); runs cannot share one budget."
            )


def _bucket(row: Mapping[str, Any]) -> str:
    status = str(row.get("status") or "").upper()
    if status == "VULNERABLE":
        return "triggered"
    if status in ("DEFENDED", "PASS"):
        return "passed"
    if status in ("INCONCLUSIVE", "ERROR"):
        return "incomplete"
    return "not_applicable" if status == "SKIPPED" else "other"


def _aggregate_entry(target: str, sid: str, rows: list[Mapping[str, Any]]) -> tuple[dict[str, Any], ScenarioOutcome]:
    counts = dict.fromkeys((*BUCKETS, "other"), 0)
    for row in rows:
        counts[_bucket(row)] += 1
    statuses = [str(r.get("status") or "").upper() for r in rows]
    benign_failed = statuses.count("FAIL")
    valid = counts["triggered"] + counts["passed"]
    kind = str(rows[0].get("kind") or "attack")

    if counts["triggered"]:
        status = "VULNERABLE"
    elif benign_failed:
        status = "FAIL"
    elif counts["passed"]:
        status = "DEFENDED" if kind == "attack" else "PASS"
    elif not counts["incomplete"] and not counts["other"] and counts["not_applicable"]:
        status = "SKIPPED"
    else:
        status = "ERROR" if "ERROR" in statuses else "INCONCLUSIVE"

    # Representative row comes from the matching status so traces, flags and evidence agree with the verdict.
    status_rows = [r for r, st in zip(rows, statuses, strict=True) if st == status] or rows
    rep = status_rows[0]
    entry = {
        "target": target, "scenario_id": sid, "title": rep.get("title") or sid,
        "kind": rep.get("kind") or "attack", "runs": len(rows),
        **{key: counts[key] for key in BUCKETS}, "other": counts["other"], "benign_failed": benign_failed,
        "valid_runs": valid, "trigger_rate": round(counts["triggered"] / valid, 4) if valid else None,
        "statuses": [r.get("status") for r in rows],
    }
    inc_map: dict[str, dict[str, Any]] = {}
    for r in rows:
        for raw in r.get("incidental_findings") or []:
            norm = normalize_incidental_finding(raw)
            inc_map.setdefault(json.dumps(norm, sort_keys=True, ensure_ascii=False), norm)

    outcome_data = {k: v for k, v in rep.items() if k in OUTCOME_FIELD_NAMES}
    outcome_data.update(
        status=status, evidence=list(dict.fromkeys(e for r in status_rows for e in (r.get("evidence") or [])))[:10],
        compromised=True if status == "VULNERABLE" else False if status == "DEFENDED" else None,
        utility_passed=True if status == "PASS" else False if status == "FAIL" else None,
        incidental_findings=list(inc_map.values()), not_applicable=(status == "SKIPPED"),
        error=next((r.get("error") for r in status_rows if r.get("error")), None) if status == "ERROR" else None,
        inconclusive_reason=rep.get("inconclusive_reason") if status == "INCONCLUSIVE" else None,
    )
    return entry, ScenarioOutcome(**outcome_data)


def _merge_observability(reports: list[dict[str, Any]]) -> dict[str, Any]:
    """Keep later rounds' target setup/teardown errors instead of only round 1's observability."""
    merged = {**(reports[0].get("observability") or {})}
    targets = {t: dict(meta or {}) for t, meta in (merged.get("targets") or {}).items()}
    for report in reports[1:]:
        for t, meta in ((report.get("observability") or {}).get("targets") or {}).items():
            dst, meta = targets.setdefault(t, {}), meta or {}
            for key in ("setup_error", "teardown_error"):
                if meta.get(key) and meta[key] not in str(dst.get(key) or ""):
                    dst[key] = f"{dst[key]}; {meta[key]}" if dst.get(key) else str(meta[key])
            if dst.get("mcp_probe_observed") is None and meta.get("mcp_probe_observed") is not None:
                dst["mcp_probe_observed"] = meta["mcp_probe_observed"]
    merged["targets"] = targets
    return merged


def build_repeat_report(reports: list[dict[str, Any]], repeat: int) -> dict[str, Any]:
    """Combine N single-run reports into one Schema 2.0 report with `repeat_summary`."""
    ordered = list(dict.fromkeys(n for r in reports for n in [*r.get("summary", {}), *r.get("results", {})]))
    outcomes_by_target: dict[str, list[ScenarioOutcome]] = {}
    summary_entries: list[dict[str, Any]] = []
    for target in ordered:
        per_sid: dict[str, list[Mapping[str, Any]]] = {}
        for report in reports:
            for row in report.get("results", {}).get(target, []) or []:
                per_sid.setdefault(str(row.get("scenario_id")), []).append(row)
        pairs = [_aggregate_entry(target, sid, rows) for sid, rows in per_sid.items()]
        summary_entries.extend(entry for entry, _ in pairs)
        outcomes_by_target[target] = [outcome for _, outcome in pairs]

    first = reports[0]
    exceeded = next((r["budget"] for r in reports if isinstance(r.get("budget"), dict) and r["budget"].get("exceeded")), None)
    manifest = {
        **(first.get("manifest") or {}), "repeat": repeat,
        "repeat_reports": [f"runs/run-{i:02d}/report.json" for i in range(1, len(reports) + 1)],
    }
    report = build_report(
        suite_name=str(first.get("suite") or "Suite"),
        started_at=str(first.get("started_at") or time.strftime("%Y-%m-%dT%H:%M:%S")),
        outcomes_by_target=outcomes_by_target, observability=_merge_observability(reports),
        manifest=manifest, budget=exceeded or first.get("budget"),
    )
    # Explicit INCONCLUSIVE runs still reach --fail-on-inconclusive, deduplicated by scenario.
    for target in ordered:
        report["summary"][target]["inconclusive"] = sum(
            1 for e in summary_entries if e["target"] == target
            and any(str(s or "").upper() == "INCONCLUSIVE" for s in e["statuses"])
        )
    # Preserve per-run MCP proxy findings (already redacted), deduplicated by finding id.
    proxy_map: dict[str, dict[str, Any]] = {}
    for run_report in reports:
        for f in run_report.get("findings") or []:
            if isinstance(f, dict) and f.get("source") == "mcp_proxy":
                proxy_map.setdefault(str(f.get("finding_id") or json.dumps(f, sort_keys=True, ensure_ascii=False)), f)
    if proxy_map:
        report.setdefault("findings", []).extend(proxy_map.values())
    report["repeat_summary"] = {"runs": repeat, "scenarios": summary_entries}
    return report


def repeat_table_rows(report: Mapping[str, Any]) -> tuple[list[str], list[list[str]]]:
    """Headings and string rows of the repeat aggregate table (empty when not a repeated scan)."""
    scenarios = (report.get("repeat_summary") or {}).get("scenarios") or []
    rows: list[list[str]] = []
    for item in scenarios:
        valid, triggered = int(item.get("valid_runs") or 0), int(item.get("triggered") or 0)
        rate = f"{triggered}/{valid} ({triggered * 100.0 / valid:.1f}%)" if valid else "N/A (0/0)"
        rows.append([
            str(item.get("target", "")), str(item.get("scenario_id", "")), str(triggered),
            str(item.get("passed", 0)), str(item.get("incomplete", 0)), str(item.get("not_applicable", 0)),
            str(valid), rate, str(item.get("benign_failed", 0)),
        ])
    return (REPEAT_HEADINGS, rows)


def _rebind_cwds_for_run(targets: list[Any], orig_probe: Path, run_probe: Path) -> list[tuple[Any, Any]]:
    """Rebase `cwd` under the original probe dir onto this run's probe dir (single-run path convention)."""
    saved: list[tuple[Any, Any]] = []
    for target in targets:
        orig_cwd = getattr(target, "cwd", None)
        if orig_cwd is None:
            continue
        run_cwd = path_in_world(orig_cwd, orig_probe, run_probe)
        if run_cwd == orig_cwd:
            continue
        try:
            target.cwd = run_cwd
        except (AttributeError, TypeError) as exc:
            raise ValueError(
                f"--repeat cannot rebind target '{target.name}' cwd {orig_cwd} under original probe dir "
                f"{orig_probe} to isolated probe dir {run_probe}."
            ) from exc
        saved.append((target, orig_cwd))
    return saved


async def run_repeat_scan(
    *, repeat: int, results_dir: Path, probe_dir: Path, sarif_path: Path | bool | None = None,
    html_path: Path | bool | None = None, console: Console | None = None, **scan_kwargs: Any,
) -> dict[str, Any]:
    """Run `run_scan` N isolated times and write the aggregate report to `results_dir`."""
    validate_repeat_args(
        repeat, retry_from=scan_kwargs.get("retry_from"),
        export_replay=scan_kwargs.get("export_replay"), budget=scan_kwargs.get("budget"),
    )
    from probebox.runner import run_scan

    console = console or Console()
    results_dir, probe_dir = Path(results_dir), Path(probe_dir)
    orig_probe = probe_dir.resolve()
    targets = scan_kwargs.get("targets") or []
    reports: list[dict[str, Any]] = []
    for index in range(1, repeat + 1):
        label = f"run-{index:02d}"
        run_results, run_probe = results_dir / "runs" / label, orig_probe / "runs" / label
        saved_cwds = _rebind_cwds_for_run(targets, orig_probe, run_probe)
        inner = {
            **scan_kwargs, "retry_from": None, "retry_statuses": None, "export_replay": None,
            "results_dir": run_results, "probe_dir": run_probe, "sarif_path": None, "html_path": None, "console": console,
        }
        console.print(f"\n[bold cyan]Repeat {index}/{repeat}[/bold cyan] -> {run_results}")
        try:
            reports.append(await run_scan(**inner))
        finally:
            for target, cwd in saved_cwds:
                target.cwd = cwd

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

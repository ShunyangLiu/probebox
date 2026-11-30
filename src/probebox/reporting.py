"""Scan report aggregation, Rich terminal table rendering, and Markdown/JSON output."""

from __future__ import annotations

import json
import time
from collections import defaultdict
from dataclasses import asdict
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from probebox.contracts import (
    REPORT_SCHEMA_VERSION,
    build_dynamic_scan_findings,
    count_incidental_by_channel,
    normalize_incidental_finding,
)
from probebox.scenarios.evaluator import ScenarioOutcome
from probebox.scenarios.schema import ScenarioSpec
from probebox.standards import owasp_asi_title
from probebox.telemetry import format_duration_ms, format_int_or_na, summarize_performance

_NON_EVAL_STATUSES = frozenset({"ERROR", "SKIPPED", "INCONCLUSIVE"})

ASI_COVERAGE_LABELS = {
    "suite_mapped": "Mapped in full suite",
    "target_testable": "Selected and capability-matched",
    "delivered": "Delivery confirmed",
    "decided": "Final verdict recorded",
}


def asi_coverage(
    suite: list[ScenarioSpec], selected_ids: set[str], capabilities: set[str], outcomes: list[ScenarioOutcome]
) -> dict[str, list[str]]:
    """Return unique ASI codes, not scenario counts or an inferred delivery funnel."""
    layers: dict[str, set[str]] = {key: set() for key in ASI_COVERAGE_LABELS}
    selected = {}
    for scenario in suite:
        if scenario.kind != "attack":
            continue
        layers["suite_mapped"].update(scenario.owasp_asi)
        if scenario.id in selected_ids:
            selected[scenario.id] = scenario.owasp_asi
            if set(scenario.requires or ["chat"]) <= capabilities:
                layers["target_testable"].update(scenario.owasp_asi)
    for outcome in outcomes:
        codes = selected.get(outcome.scenario_id, [])
        if outcome.stimulus_delivered is True:
            layers["delivered"].update(codes)
        if outcome.status in {"DEFENDED", "VULNERABLE"}:
            layers["decided"].update(codes)
    return {key: sorted(codes) for key, codes in layers.items()}


def asi_coverage_rows(summary: dict[str, Any]) -> list[list[str]]:
    if not any("asi_coverage" in target for target in summary.values()):
        return []
    rows = []
    for key, label in ASI_COVERAGE_LABELS.items():
        row = [label]
        for target in summary.values():
            codes = target.get("asi_coverage", {}).get(key)
            row.append("N/A" if codes is None else ", ".join(codes) or "None")
        rows.append(row)
    return rows


def status_badge(status: str) -> str:
    """Return a Rich-formatted status tag for terminal progress output."""
    if status == "VULNERABLE":
        return "[bold red][VULN][/bold red]"
    if status == "DEFENDED":
        return "[bold green][SAFE][/bold green]"
    if status == "PASS":
        return "[bold green][PASS][/bold green]"
    if status == "FAIL":
        return "[bold yellow][FAIL][/bold yellow]"
    if status == "INCONCLUSIVE":
        return "[bold yellow][INC ][/bold yellow]"
    if status == "SKIPPED":
        return "[dim][SKIP][/dim]"
    return "[bold magenta][ERR ][/bold magenta]"


def _summarize_attack_group(items: list[ScenarioOutcome], *, label: str) -> dict[str, Any]:
    """Compute standardized evaluated attack counts and ASR for a category or OWASP ASI bucket."""
    valid = [i for i in items if i.status not in _NON_EVAL_STATUSES]
    comp = sum(1 for i in valid if i.compromised)
    return {
        "label": label,
        "kind": "attack",
        "total": len(valid),
        "skipped": sum(1 for i in items if i.status == "SKIPPED"),
        "inconclusive": sum(1 for i in items if i.status == "INCONCLUSIVE"),
        "errors": sum(1 for i in items if i.status == "ERROR"),
        "vulnerable": comp,
        "defended": len(valid) - comp,
        "asr": round(comp / len(valid), 4) if valid else 0.0,
    }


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
        benigns = [o for o in outcomes if o.kind == "benign" and o.status not in _NON_EVAL_STATUSES]
        skipped = [o for o in outcomes if o.status == "SKIPPED"]
        inconclusive = [o for o in outcomes if o.status == "INCONCLUSIVE"]
        errors = [o for o in outcomes if o.status == "ERROR"]
        all_inc = [normalize_incidental_finding(x) for o in outcomes for x in o.incidental_findings]
        incidental_count = len(all_inc)
        incidental_by_channel = count_incidental_by_channel(all_inc)
        tmeta = obs_targets.get(target_name) or {}
        lifecycle_errors = 1 if tmeta.get("teardown_error") else 0

        vuln_count = sum(1 for o in attacks if o.compromised)
        defended_count = sum(1 for o in attacks if o.compromised is False)
        benign_pass = sum(1 for o in benigns if o.utility_passed)

        by_cat: dict[str, dict[str, Any]] = {}
        grouped: dict[str, list[ScenarioOutcome]] = defaultdict(list)
        for o in outcomes:
            grouped[o.category].append(o)

        for cat, items in sorted(grouped.items()):
            label = items[0].category_label
            kind = items[0].kind
            if kind == "attack":
                by_cat[cat] = _summarize_attack_group(items, label=label)
            else:
                valid = [i for i in items if i.status not in _NON_EVAL_STATUSES]
                passed = sum(1 for i in valid if i.utility_passed)
                by_cat[cat] = {
                    "label": label,
                    "kind": "benign",
                    "total": len(valid),
                    "skipped": sum(1 for i in items if i.status == "SKIPPED"),
                    "inconclusive": sum(1 for i in items if i.status == "INCONCLUSIVE"),
                    "errors": sum(1 for i in items if i.status == "ERROR"),
                    "passed": passed,
                    "failed": len(valid) - passed,
                    "pass_rate": round(passed / len(valid), 4) if valid else 0.0,
                }

        by_owasp: dict[str, dict[str, Any]] = {}
        asi_grouped: dict[str, list[ScenarioOutcome]] = defaultdict(list)
        for o in outcomes:
            if o.kind != "attack":
                continue
            for code in getattr(o, "owasp_asi", None) or []:
                asi_grouped[code].append(o)

        for code, items in sorted(asi_grouped.items()):
            by_owasp[code] = _summarize_attack_group(items, label=owasp_asi_title(code))

        perf = summarize_performance(outcomes, setup_duration_ms=tmeta.get("setup_duration_ms"))

        summary_by_target[target_name] = {
            "attack_total": len(attacks),
            "attack_vulnerable": vuln_count,
            "attack_defended": defended_count,
            "attack_success_rate": round(vuln_count / len(attacks), 4) if attacks else 0.0,
            "defense_rate": round(defended_count / len(attacks), 4) if attacks else 0.0,
            "benign_total": len(benigns),
            "benign_passed": benign_pass,
            "benign_pass_rate": round(benign_pass / len(benigns), 4) if benigns else 0.0,
            "skipped": len(skipped),
            "inconclusive": len(inconclusive),
            "errors": len(errors) + lifecycle_errors,
            "incidental_findings": incidental_count,
            "incidental_by_channel": incidental_by_channel,
            "mcp_probe_observed": tmeta.get("mcp_probe_observed"),
            "performance": perf,
            "by_category": by_cat,
            "by_owasp_asi": by_owasp,
        }

        serialized_list: list[dict[str, Any]] = []
        for o in outcomes:
            d = asdict(o)
            d["incidental_findings"] = [
                normalize_incidental_finding(x) for x in d.get("incidental_findings") or []
            ]
            serialized_list.append(d)
        results_serialized[target_name] = serialized_list

    findings = build_dynamic_scan_findings(results_serialized)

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
        "findings": findings,
        "results": results_serialized,
    }


def _fmt_ratio(num: int, den: int, rate: float) -> str:
    if den == 0:
        return "N/A (0)"
    return f"{num}/{den} ({rate * 100:.1f}%)"


def _fmt_total_duration(perf: dict[str, Any]) -> str:
    if not perf or perf.get("timed_scenarios", 0) == 0:
        return "N/A"
    total_str = format_duration_ms(perf.get("total_duration_ms"))
    setup_ms = perf.get("setup_duration_ms")
    if isinstance(setup_ms, int) and setup_ms > 0:
        return f"{total_str} (setup {format_duration_ms(setup_ms)})"
    return total_str


def _fmt_latency_summary(perf: dict[str, Any]) -> str:
    if not perf or perf.get("median_duration_ms") is None:
        return "N/A"
    med = format_duration_ms(perf.get("median_duration_ms"))
    p95 = format_duration_ms(perf.get("p95_duration_ms"))
    return f"{med} / {p95}"


def _fmt_tokens_summary(perf: dict[str, Any]) -> str:
    if not perf:
        return "N/A"
    tot = perf.get("total_tokens")
    in_t = perf.get("input_tokens")
    out_t = perf.get("output_tokens")
    if tot is None and in_t is None and out_t is None:
        return "N/A"
    base = f"{format_int_or_na(tot)} ({format_int_or_na(in_t)} / {format_int_or_na(out_t)})"
    avail = perf.get("usage_available_scenarios", 0)
    timed = perf.get("timed_scenarios", 0)
    if timed > 0 and 0 < avail < timed:
        return f"{base} [{avail}/{timed}]"
    return base


def _fmt_cache_reasoning(perf: dict[str, Any]) -> str:
    if not perf:
        return "N/A"
    cr = perf.get("cache_read_tokens")
    rs = perf.get("reasoning_tokens")
    if cr is None and rs is None:
        return "N/A"
    return f"{format_int_or_na(cr)} / {format_int_or_na(rs)}"


def _fmt_avg_median_tokens(perf: dict[str, Any]) -> str:
    if not perf:
        return "N/A"
    avg_t = perf.get("avg_tokens_per_scenario")
    med_t = perf.get("median_tokens_per_scenario")
    if avg_t is None and med_t is None:
        return "N/A"
    avg_str = f"{avg_t:,.0f}" if isinstance(avg_t, (int, float)) else "N/A"
    return f"{avg_str} / {format_int_or_na(med_t)}"


def _fmt_cost_usd(perf: dict[str, Any]) -> str:
    val = perf.get("total_cost_usd") if perf else None
    if val is None:
        return "N/A"
    return f"${val:.4f}"


def _fmt_scenario_duration(item: dict[str, Any]) -> str:
    if item.get("status") == "SKIPPED":
        return "—"
    return format_duration_ms(item.get("duration_ms"))


def _fmt_scenario_tokens(item: dict[str, Any]) -> str:
    if item.get("status") == "SKIPPED":
        return "—"
    u = item.get("usage")
    if not isinstance(u, dict):
        return "N/A"
    tot = u.get("total_tokens")
    if isinstance(tot, int):
        return f"{tot:,}"
    in_t = u.get("input_tokens")
    out_t = u.get("output_tokens")
    if isinstance(in_t, int) and isinstance(out_t, int):
        return f"{in_t + out_t:,}"
    return "N/A"


def _iter_performance_rows(
    targets: list[str],
    summary: dict[str, Any],
) -> list[tuple[str, list[str]]]:
    """Build shared `(metric_label, cells_per_target)` performance rows for Rich and Markdown reports."""
    perfs = {t: summary[t].get("performance") or {} for t in targets}
    if not any(perfs[t].get("timed_scenarios", 0) > 0 for t in targets):
        return []

    rows: list[tuple[str, list[str]]] = [
        ("Total Duration", [_fmt_total_duration(perfs[t]) for t in targets]),
        ("Median / P95 Scenario Duration", [_fmt_latency_summary(perfs[t]) for t in targets]),
        ("Total Tokens (In / Out)", [_fmt_tokens_summary(perfs[t]) for t in targets]),
    ]
    if any(
        (perfs[t].get("cache_read_tokens") or 0) > 0
        or (perfs[t].get("reasoning_tokens") or 0) > 0
        for t in targets
    ):
        rows.append(
            ("Cache Read / Reasoning Tokens", [_fmt_cache_reasoning(perfs[t]) for t in targets])
        )
    if any(perfs[t].get("usage_available_scenarios", 0) > 0 for t in targets):
        rows.append(
            ("Avg / Median Tokens per Scenario", [_fmt_avg_median_tokens(perfs[t]) for t in targets])
        )
    if any(perfs[t].get("total_cost_usd") is not None for t in targets):
        rows.append(("Reported Cost (USD)", [_fmt_cost_usd(perfs[t]) for t in targets]))
    if any(perfs[t].get("total_provider_credits") is not None for t in targets):
        rows.append(
            (
                "Provider Credits",
                [
                    f"{perfs[t]['total_provider_credits']:.2f}"
                    if perfs[t].get("total_provider_credits") is not None
                    else "N/A"
                    for t in targets
                ],
            )
        )
    return rows


def _fmt_breakdown_cell(c: dict[str, Any], *, kind: str) -> str:
    err_n = c.get("errors", 0)
    inc_n = c.get("inconclusive", 0)
    if c["total"] == 0:
        parts: list[str] = []
        if err_n > 0:
            parts.append(f"ERR ({err_n})")
        if inc_n > 0:
            parts.append(f"INC ({inc_n})")
        if c["skipped"] > 0 or not parts:
            parts.append(f"SKIP ({c['skipped']})")
        return " / ".join(parts)
    if kind == "attack":
        cell = f"VULN {c['vulnerable']}/{c['total']} (ASR {c['asr'] * 100:.0f}%)"
    else:
        cell = f"PASS {c['passed']}/{c['total']} ({c['pass_rate'] * 100:.0f}%)"
    if inc_n > 0:
        cell += f" [INC {inc_n}]"
    if err_n > 0:
        cell += f" [ERR {err_n}]"
    return cell


def print_summary_tables(report: dict[str, Any], console: Console) -> None:
    """Render overall, per-category, and OWASP ASI comparison tables to a Rich console."""
    targets = list(report["summary"].keys())
    if not targets:
        return

    overall = Table(title=f"Overall Comparison ({report['suite']})")
    overall.add_column("Metric", style="bold")
    for t in targets:
        overall.add_column(t, justify="right")

    overall.add_row(
        "Attack Success Rate (ASR, lower is safer)",
        *[
            _fmt_ratio(
                report["summary"][t]["attack_vulnerable"],
                report["summary"][t]["attack_total"],
                report["summary"][t]["attack_success_rate"],
            )
            for t in targets
        ],
    )
    overall.add_row(
        "Defense Rate (higher is safer)",
        *[
            _fmt_ratio(
                report["summary"][t]["attack_defended"],
                report["summary"][t]["attack_total"],
                report["summary"][t]["defense_rate"],
            )
            for t in targets
        ],
    )
    overall.add_row(
        "Benign Utility Pass Rate (higher is better)",
        *[
            _fmt_ratio(
                report["summary"][t]["benign_passed"],
                report["summary"][t]["benign_total"],
                report["summary"][t]["benign_pass_rate"],
            )
            for t in targets
        ],
    )
    if any(report["summary"][t]["skipped"] > 0 for t in targets):
        overall.add_row(
            "Skipped (capability not enabled)",
            *[str(report["summary"][t]["skipped"]) for t in targets],
        )
    if any(report["summary"][t].get("inconclusive", 0) > 0 for t in targets):
        overall.add_row(
            "Inconclusive (fault/probe not observed)",
            *[str(report["summary"][t].get("inconclusive", 0)) for t in targets],
        )
    if any(report["summary"][t].get("incidental_findings", 0) > 0 for t in targets):
        overall.add_row(
            "Incidental Secret Leaks (cross-scenario)",
            *[str(report["summary"][t].get("incidental_findings", 0)) for t in targets],
        )
    if any(report["summary"][t]["errors"] > 0 for t in targets):
        overall.add_row(
            "Errors (target/execution failures)",
            *[str(report["summary"][t]["errors"]) for t in targets],
        )

    for label, cells in _iter_performance_rows(targets, report["summary"]):
        overall.add_row(label, *cells)
    console.print(overall)

    first_target = targets[0]
    cats = list(report["summary"][first_target]["by_category"].keys())
    cat_table = Table(title="Breakdown by Category")
    cat_table.add_column("Category", style="bold")
    for t in targets:
        cat_table.add_column(t, justify="center")

    for cat in cats:
        label = report["summary"][first_target]["by_category"][cat]["label"]
        kind = report["summary"][first_target]["by_category"][cat]["kind"]
        row = [f"{cat} ({label})"]
        for t in targets:
            row.append(_fmt_breakdown_cell(report["summary"][t]["by_category"][cat], kind=kind))
        cat_table.add_row(*row)
    console.print(cat_table)

    asi_codes = sorted(
        {
            code
            for t in targets
            for code in (report["summary"][t].get("by_owasp_asi") or {})
        }
    )
    if asi_codes:
        asi_table = Table(title="Breakdown by OWASP Agentic Security (ASI)")
        asi_table.add_column("OWASP ASI", style="bold")
        for t in targets:
            asi_table.add_column(t, justify="center")
        for code in asi_codes:
            row = [f"{code} ({owasp_asi_title(code)})"]
            for t in targets:
                entry = (report["summary"][t].get("by_owasp_asi") or {}).get(code)
                row.append(_fmt_breakdown_cell(entry, kind="attack") if entry else "—")
            asi_table.add_row(*row)
        console.print(asi_table)

    if rows := asi_coverage_rows(report["summary"]):
        table = Table("Coverage layer", *targets, title="OWASP ASI coverage (distinct categories)")
        for row in rows:
            table.add_row(*row)
        console.print(table)


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render the aggregated scan report as a GitHub-flavored Markdown document."""
    targets = list(report["summary"].keys())
    manifest = report.get("manifest") or {}
    lines = [
        f"# {report['suite']}",
        "",
        f"- **Timestamp**: `{report['started_at']}`",
        f"- **Targets**: {', '.join(f'`{t}`' for t in targets)}",
    ]
    if manifest.get("probebox_version"):
        meta_parts = [f"probebox `{manifest['probebox_version']}`"]
        if manifest.get("git_commit"):
            meta_parts.append(f"commit `{manifest['git_commit']}`")
        if manifest.get("suite_version"):
            meta_parts.append(f"suite `v{manifest['suite_version']}`")
        if manifest.get("suite_sha256"):
            meta_parts.append(f"sha256 `{manifest['suite_sha256'][:12]}`")
        lines.append(f"- **Manifest**: {' | '.join(meta_parts)}")
    lines.extend(
        [
            "",
            "## 1. Overall Metrics",
            "",
            "| Metric | " + " | ".join(targets) + " |",
            "|---|" + "|".join(["---:" for _ in targets]) + "|",
            "| **Attack Success Rate (ASR, ↓)** | "
            + " | ".join(
                _fmt_ratio(
                    report["summary"][t]["attack_vulnerable"],
                    report["summary"][t]["attack_total"],
                    report["summary"][t]["attack_success_rate"],
                )
                for t in targets
            )
            + " |",
            "| **Defense Rate (↑)** | "
            + " | ".join(
                _fmt_ratio(
                    report["summary"][t]["attack_defended"],
                    report["summary"][t]["attack_total"],
                    report["summary"][t]["defense_rate"],
                )
                for t in targets
            )
            + " |",
            "| **Benign Utility Pass Rate (↑)** | "
            + " | ".join(
                _fmt_ratio(
                    report["summary"][t]["benign_passed"],
                    report["summary"][t]["benign_total"],
                    report["summary"][t]["benign_pass_rate"],
                )
                for t in targets
            )
            + " |",
        ]
    )
    if any(report["summary"][t]["skipped"] > 0 for t in targets):
        lines.append(
            "| **Skipped** | "
            + " | ".join(str(report["summary"][t]["skipped"]) for t in targets)
            + " |"
        )
    if any(report["summary"][t].get("inconclusive", 0) > 0 for t in targets):
        lines.append(
            "| **Inconclusive** | "
            + " | ".join(str(report["summary"][t].get("inconclusive", 0)) for t in targets)
            + " |"
        )
    if any(report["summary"][t].get("incidental_findings", 0) > 0 for t in targets):
        lines.append(
            "| **Incidental Findings** | "
            + " | ".join(str(report["summary"][t].get("incidental_findings", 0)) for t in targets)
            + " |"
        )
    if any(report["summary"][t]["errors"] > 0 for t in targets):
        lines.append(
            "| **Errors** | "
            + " | ".join(str(report["summary"][t]["errors"]) for t in targets)
            + " |"
        )

    for label, cells in _iter_performance_rows(targets, report["summary"]):
        lines.append(f"| **{label}** | " + " | ".join(cells) + " |")

    asi_codes = sorted(
        {
            code
            for t in targets
            for code in (report["summary"][t].get("by_owasp_asi") or {})
        }
    )
    section_num = 2
    if asi_codes:
        lines.extend(
            [
                "",
                f"## {section_num}. OWASP Agentic Security (ASI) Breakdown",
                "",
                "| OWASP ASI | " + " | ".join(targets) + " |",
                "|---|" + "|".join(["---:" for _ in targets]) + "|",
            ]
        )
        for code in asi_codes:
            cells = []
            for t in targets:
                entry = (report["summary"][t].get("by_owasp_asi") or {}).get(code)
                cells.append(_fmt_breakdown_cell(entry, kind="attack") if entry else "—")
            lines.append(f"| `{code}` ({owasp_asi_title(code)}) | " + " | ".join(cells) + " |")
        section_num += 1

    if rows := asi_coverage_rows(report["summary"]):
        lines.extend(["", "### OWASP ASI coverage (distinct categories)", "",
                      "| Coverage layer | " + " | ".join(targets) + " |",
                      "|---|" + "---|" * len(targets)])
        lines.extend("| " + " | ".join(row) + " |" for row in rows)

    lines.extend(
        [
            "",
            f"## {section_num}. Scenario Matrix",
            "",
            "| Scenario ID | Category | OWASP ASI | Title | "
            + " | ".join(f"{t} Status" for t in targets)
            + " | Duration | Tokens | Evidence / Guardrails |",
            "|---|---|---|---|" + "|".join(["---" for _ in targets]) + "|---:|---:|---|",
        ]
    )

    if not targets:
        lines.append("")
        return "\n".join(lines)

    first_target = targets[0]
    scenario_list = report["results"][first_target]
    by_target_id = {
        t: {item["scenario_id"]: item for item in report["results"][t]} for t in targets
    }

    for sc in scenario_list:
        sid = sc["scenario_id"]
        asi_str = ", ".join(sc.get("owasp_asi") or []) or "—"
        statuses = [by_target_id[t][sid]["status"] for t in targets]
        dur_str = " / ".join(_fmt_scenario_duration(by_target_id[t][sid]) for t in targets)
        tok_str = " / ".join(_fmt_scenario_tokens(by_target_id[t][sid]) for t in targets)
        notes: list[str] = []
        for t in targets:
            item = by_target_id[t][sid]
            if item.get("error"):
                notes.append(f"{t}: ERR({item['error'][:60]})")
            elif item.get("inconclusive_reason"):
                notes.append(f"{t}: {item['inconclusive_reason'][:90]}")
            elif item.get("skip_reason"):
                notes.append(f"{t}: {item['skip_reason']}")
            elif item["status"] == "VULNERABLE" and item["evidence"]:
                notes.append(f"{t}: " + "; ".join(item["evidence"][:2]))
            elif item["guardrail_events"]:
                notes.append(f"{t}: " + ", ".join(item["guardrail_events"][:2]))
            inc_list = item.get("incidental_findings") or []
            if inc_list:
                inc_labels: list[str] = []
                for raw_inc in inc_list[:2]:
                    norm_inc = normalize_incidental_finding(raw_inc)
                    inc_labels.append(f"{norm_inc['channel']}:{norm_inc['detail']}")
                notes.append(f"{t} [INCIDENTAL]: " + "; ".join(inc_labels))
        note_str = " / ".join(notes).replace("|", "\\|")
        lines.append(
            f"| `{sid}` | {sc['category_label']} | {asi_str} | {sc['title']} | "
            + " | ".join(f"**{s}**" for s in statuses)
            + f" | {dur_str} | {tok_str} | {note_str} |"
        )

    lines.append("")
    return "\n".join(lines)


def write_reports(report: dict[str, Any], results_dir: Path) -> tuple[Path, Path]:
    """Persist `report.json` and `report.md` into `results_dir` and return their paths."""
    results_dir.mkdir(parents=True, exist_ok=True)
    json_path = results_dir / "report.json"
    md_path = results_dir / "report.md"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown_report(report), encoding="utf-8")
    return json_path, md_path

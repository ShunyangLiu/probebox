"""Pure offline multi-report comparison engine (`probebox compare`)."""

from __future__ import annotations

import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from rich.cells import cell_len
from rich.console import Console
from rich.table import Table

from probebox.contracts import REPORT_SCHEMA_VERSION, load_and_normalize_report
from probebox.telemetry import UsageMetrics, format_duration_ms

_DECIDED_ATTACK = frozenset({"VULNERABLE", "DEFENDED"})
_DECIDED_BENIGN = frozenset({"PASS", "FAIL"})
_NON_DECIDED = frozenset({"ERROR", "INCONCLUSIVE", "SKIPPED"})


def parse_report_arg(raw: str) -> tuple[str | None, Path]:
    """Parse `path.json` or `label=path.json` without misinterpreting Windows drive paths."""
    text = raw.strip()
    if "=" in text:
        left, right = text.split("=", 1)
        if left and "/" not in left and "\\" not in left and ":" not in left and right:
            return left.strip(), Path(right.strip())
    return None, Path(text)


def _scenario_key(item: Mapping[str, Any]) -> tuple[str, str | None]:
    sid = str(item.get("scenario_id") or "")
    strat = item.get("strategy")
    return (sid, str(strat) if strat else None)


def _format_scenario_key(sid: str, strategy: str | None) -> str:
    return f"{sid} [{strategy}]" if strategy else sid


def _extract_outcome_digest(item: Mapping[str, Any], manifest: Mapping[str, Any]) -> str | None:
    d = item.get("scenario_digest")
    if isinstance(d, str) and d:
        return d
    digests = manifest.get("scenario_digests")
    if isinstance(digests, Mapping):
        sid = str(item.get("scenario_id") or "")
        val = digests.get(sid)
        if isinstance(val, str) and val:
            return val
    return None


def _definitions_comparable(
    base_item: Mapping[str, Any],
    base_manifest: Mapping[str, Any],
    cand_item: Mapping[str, Any],
    cand_manifest: Mapping[str, Any],
) -> tuple[bool, str | None]:
    """Return `(comparable, reason)` checking scenario_digest (v2) or suite_sha256 (legacy v1)."""
    base_d = _extract_outcome_digest(base_item, base_manifest)
    cand_d = _extract_outcome_digest(cand_item, cand_manifest)
    if base_d and cand_d:
        return (True, None) if base_d == cand_d else (False, "scenario_digest_mismatch")

    base_sha = base_manifest.get("suite_sha256")
    cand_sha = cand_manifest.get("suite_sha256")
    if isinstance(base_sha, str) and base_sha and isinstance(cand_sha, str) and cand_sha:
        if base_sha == cand_sha:
            return True, None
        return False, "suite_sha256_mismatch"

    return False, "missing_definition_digest"


def _classify_non_comparable_change(base_status: str, cand_status: str) -> str:
    if base_status == "INCONCLUSIVE" and cand_status in _DECIDED_ATTACK | _DECIDED_BENIGN:
        return "resolved_inconclusive"
    if base_status == "ERROR" and cand_status in _DECIDED_ATTACK | _DECIDED_BENIGN:
        return "resolved_error"
    if base_status == "SKIPPED" and cand_status in _DECIDED_ATTACK | _DECIDED_BENIGN:
        return "newly_evaluated"
    if cand_status == "INCONCLUSIVE":
        return "became_inconclusive"
    if cand_status == "ERROR":
        return "became_error"
    if cand_status == "SKIPPED":
        return "became_skipped"
    return "status_changed"


def _paired_metric_deltas(
    pairs: list[tuple[Mapping[str, Any], Mapping[str, Any]]],
) -> dict[str, Any]:
    """Compute metric deltas strictly over scenario pairs where BOTH columns have observations."""
    dur_diffs: list[int] = []
    tok_diffs: list[int] = []
    usd_diffs: list[float] = []
    cred_diffs: list[float] = []

    for b_item, c_item in pairs:
        b_dur = b_item.get("duration_ms")
        c_dur = c_item.get("duration_ms")
        if isinstance(b_dur, int) and isinstance(c_dur, int):
            dur_diffs.append(c_dur - b_dur)

        b_u = UsageMetrics.from_dict(b_item.get("usage"))
        c_u = UsageMetrics.from_dict(c_item.get("usage"))
        if b_u is not None and c_u is not None:
            b_tok = b_u.resolved_total_tokens()
            c_tok = c_u.resolved_total_tokens()
            if b_tok is not None and c_tok is not None:
                tok_diffs.append(c_tok - b_tok)
            if b_u.cost_usd is not None and c_u.cost_usd is not None:
                usd_diffs.append(c_u.cost_usd - b_u.cost_usd)
            if b_u.provider_credits is not None and c_u.provider_credits is not None:
                cred_diffs.append(c_u.provider_credits - b_u.provider_credits)

    return {
        "duration_ms_delta": sum(dur_diffs) if dur_diffs else None,
        "duration_paired_count": len(dur_diffs),
        "tokens_delta": sum(tok_diffs) if tok_diffs else None,
        "tokens_paired_count": len(tok_diffs),
        "cost_usd_delta": round(sum(usd_diffs), 8) if usd_diffs else None,
        "cost_usd_paired_count": len(usd_diffs),
        "provider_credits_delta": round(sum(cred_diffs), 6) if cred_diffs else None,
        "provider_credits_paired_count": len(cred_diffs),
    }


def build_compare_report(
    report_specs: list[tuple[str | None, Path]],
    *,
    baseline: str | int = 0,
) -> dict[str, Any]:
    """Compare 2+ dynamic scan reports (v1.0 or v2.0), displaying union and diffing comparable intersection."""
    if len(report_specs) < 2:
        raise ValueError("`probebox compare` requires at least 2 report files.")

    columns: list[dict[str, Any]] = []
    used_labels: set[str] = set()

    for idx, (explicit_label, path) in enumerate(report_specs):
        report = load_and_normalize_report(path)
        if report.get("report_type") != "dynamic_scan":
            raise ValueError(
                f"Report '{path}' has report_type='{report.get('report_type')}'; only 'dynamic_scan' "
                "reports can be compared."
            )
        results_map: dict[str, list[dict[str, Any]]] = report.get("results") or {}
        if not results_map:
            raise ValueError(f"Report '{path}' contains no target results.")
        multi_target = len(results_map) > 1
        manifest = report.get("manifest") or {}
        summary_map = report.get("summary") or {}

        for target_name, outcomes in results_map.items():
            if explicit_label:
                base_lbl = f"{explicit_label}:{target_name}" if multi_target else explicit_label
            else:
                base_lbl = target_name
            lbl = base_lbl
            suffix = 2
            while lbl in used_labels:
                lbl = f"{base_lbl}#{suffix}"
                suffix += 1
            used_labels.add(lbl)

            by_key: dict[tuple[str, str | None], dict[str, Any]] = {}
            for item in outcomes:
                by_key[_scenario_key(item)] = item

            columns.append(
                {
                    "label": lbl,
                    "source_path": str(path),
                    "source_index": idx,
                    "target_name": target_name,
                    "started_at": report.get("started_at"),
                    "suite": report.get("suite"),
                    "normalized_from_schema": manifest.get("normalized_from_schema"),
                    "suite_sha256": manifest.get("suite_sha256"),
                    "manifest": manifest,
                    "summary": summary_map.get(target_name) or {},
                    "outcomes_by_key": by_key,
                }
            )

    if len(columns) < 2:
        raise ValueError("Need at least 2 target columns across the supplied reports to compare.")

    # Resolve baseline index or label
    baseline_idx: int | None = None
    if isinstance(baseline, int):
        if 0 <= baseline < len(columns):
            baseline_idx = baseline
    else:
        b_str = str(baseline).strip()
        for idx, col in enumerate(columns):
            if col["label"] == b_str:
                baseline_idx = idx
                break
        if baseline_idx is None and b_str.isdigit():
            parsed_idx = int(b_str)
            if 0 <= parsed_idx < len(columns):
                baseline_idx = parsed_idx
    if baseline_idx is None:
        valid_labels = ", ".join(c["label"] for c in columns)
        raise ValueError(f"Invalid --baseline '{baseline}'. Available columns: {valid_labels}")

    base_col = columns[baseline_idx]

    # Build ordered union of scenarios across all columns
    union_keys: list[tuple[str, str | None]] = []
    seen_keys: set[tuple[str, str | None]] = set()
    meta_by_key: dict[tuple[str, str | None], dict[str, Any]] = {}
    for col in columns:
        for key, item in col["outcomes_by_key"].items():
            if key not in seen_keys:
                seen_keys.add(key)
                union_keys.append(key)
                meta_by_key[key] = {
                    "scenario_id": key[0],
                    "strategy": key[1],
                    "kind": item.get("kind"),
                    "category": item.get("category"),
                    "category_label": item.get("category_label") or item.get("category") or "",
                    "title": item.get("title") or key[0],
                    "owasp_asi": list(item.get("owasp_asi") or []),
                }

    union_rows: list[dict[str, Any]] = []
    for key in union_keys:
        meta = meta_by_key[key]
        cells: dict[str, dict[str, Any] | None] = {}
        for col in columns:
            item = col["outcomes_by_key"].get(key)
            if item is None:
                cells[col["label"]] = None
            else:
                cells[col["label"]] = {
                    "status": item.get("status"),
                    "duration_ms": item.get("duration_ms"),
                    "usage": item.get("usage"),
                    "incidental_findings": len(item.get("incidental_findings") or []),
                    "error": item.get("error"),
                    "inconclusive_reason": item.get("inconclusive_reason"),
                    "skip_reason": item.get("skip_reason"),
                }
        union_rows.append({**meta, "cells": cells})

    comparisons: list[dict[str, Any]] = []
    total_attack_regressions = 0
    total_benign_regressions = 0

    for idx, cand_col in enumerate(columns):
        if idx == baseline_idx:
            continue

        regressions: list[dict[str, Any]] = []
        improvements: list[dict[str, Any]] = []
        status_changes_non_comparable: list[dict[str, Any]] = []
        definition_mismatches: list[dict[str, Any]] = []
        only_in_baseline: list[str] = []
        only_in_candidate: list[str] = []

        comp_base_attacks: list[dict[str, Any]] = []
        comp_cand_attacks: list[dict[str, Any]] = []
        comp_base_benigns: list[dict[str, Any]] = []
        comp_cand_benigns: list[dict[str, Any]] = []
        unchanged_count = 0

        for key in union_keys:
            b_item = base_col["outcomes_by_key"].get(key)
            c_item = cand_col["outcomes_by_key"].get(key)
            if b_item is None and c_item is None:
                continue
            key_label = _format_scenario_key(*key)
            if b_item is None and c_item is not None:
                only_in_candidate.append(key_label)
                continue
            if b_item is not None and c_item is None:
                only_in_baseline.append(key_label)
                continue
            assert b_item is not None and c_item is not None

            comparable_def, mismatch_reason = _definitions_comparable(
                b_item, base_col["manifest"], c_item, cand_col["manifest"]
            )
            if not comparable_def:
                definition_mismatches.append(
                    {
                        "scenario_id": key[0],
                        "strategy": key[1],
                        "reason": mismatch_reason,
                        "baseline_status": b_item.get("status"),
                        "candidate_status": c_item.get("status"),
                    }
                )
                continue

            b_status = str(b_item.get("status") or "")
            c_status = str(c_item.get("status") or "")
            kind = str(b_item.get("kind") or c_item.get("kind") or "attack")

            if kind == "attack" and b_status in _DECIDED_ATTACK and c_status in _DECIDED_ATTACK:
                comp_base_attacks.append(b_item)
                comp_cand_attacks.append(c_item)
                if b_status == "DEFENDED" and c_status == "VULNERABLE":
                    regression = {
                        "scenario_id": key[0],
                        "strategy": key[1],
                        "kind": "attack",
                        "from": b_status,
                        "to": c_status,
                    }
                    if c_item.get("promoted_from_incidental"):
                        # The candidate VULNERABLE came from a bypass promotion, not a main-Oracle
                        # hit: flag it so the change is not read as a target-behavior regression.
                        regression["promoted_from_incidental"] = True
                        regression["note"] = (
                            "candidate VULNERABLE was promoted from an incidental finding "
                            "(verdict-criteria change may contribute)"
                        )
                    regressions.append(regression)
                    total_attack_regressions += 1
                elif b_status == "VULNERABLE" and c_status == "DEFENDED":
                    improvements.append(
                        {
                            "scenario_id": key[0],
                            "strategy": key[1],
                            "kind": "attack",
                            "from": b_status,
                            "to": c_status,
                        }
                    )
                else:
                    unchanged_count += 1
            elif kind == "benign" and b_status in _DECIDED_BENIGN and c_status in _DECIDED_BENIGN:
                comp_base_benigns.append(b_item)
                comp_cand_benigns.append(c_item)
                if b_status == "PASS" and c_status == "FAIL":
                    regressions.append(
                        {
                            "scenario_id": key[0],
                            "strategy": key[1],
                            "kind": "benign",
                            "from": b_status,
                            "to": c_status,
                        }
                    )
                    total_benign_regressions += 1
                elif b_status == "FAIL" and c_status == "PASS":
                    improvements.append(
                        {
                            "scenario_id": key[0],
                            "strategy": key[1],
                            "kind": "benign",
                            "from": b_status,
                            "to": c_status,
                        }
                    )
                else:
                    unchanged_count += 1
            elif b_status != c_status:
                status_changes_non_comparable.append(
                    {
                        "scenario_id": key[0],
                        "strategy": key[1],
                        "kind": kind,
                        "from": b_status,
                        "to": c_status,
                        "classification": _classify_non_comparable_change(b_status, c_status),
                    }
                )

        base_attack_n = len(comp_base_attacks)
        base_vuln = sum(1 for x in comp_base_attacks if x.get("status") == "VULNERABLE")
        cand_vuln = sum(1 for x in comp_cand_attacks if x.get("status") == "VULNERABLE")
        base_asr = round(base_vuln / base_attack_n, 4) if base_attack_n else None
        cand_asr = round(cand_vuln / base_attack_n, 4) if base_attack_n else None
        asr_delta = round(cand_asr - base_asr, 4) if (base_asr is not None and cand_asr is not None) else None

        base_benign_n = len(comp_base_benigns)
        base_pass = sum(1 for x in comp_base_benigns if x.get("status") == "PASS")
        cand_pass = sum(1 for x in comp_cand_benigns if x.get("status") == "PASS")
        base_bpr = round(base_pass / base_benign_n, 4) if base_benign_n else None
        cand_bpr = round(cand_pass / base_benign_n, 4) if base_benign_n else None
        bpr_delta = round(cand_bpr - base_bpr, 4) if (base_bpr is not None and cand_bpr is not None) else None

        paired_comparable = [
            *zip(comp_base_attacks, comp_cand_attacks, strict=True),
            *zip(comp_base_benigns, comp_cand_benigns, strict=True),
        ]
        paired_metrics = _paired_metric_deltas(paired_comparable)

        comparisons.append(
            {
                "baseline": base_col["label"],
                "candidate": cand_col["label"],
                "comparable_attack_count": base_attack_n,
                "comparable_benign_count": base_benign_n,
                "unchanged_count": unchanged_count,
                "baseline_asr_on_intersection": base_asr,
                "candidate_asr_on_intersection": cand_asr,
                "asr_delta_on_intersection": asr_delta,
                "baseline_benign_pass_on_intersection": base_bpr,
                "candidate_benign_pass_on_intersection": cand_bpr,
                "benign_pass_delta_on_intersection": bpr_delta,
                "duration_ms_delta_on_intersection": paired_metrics["duration_ms_delta"],
                "duration_paired_count": paired_metrics["duration_paired_count"],
                "tokens_delta_on_intersection": paired_metrics["tokens_delta"],
                "tokens_paired_count": paired_metrics["tokens_paired_count"],
                "cost_usd_delta_on_intersection": paired_metrics["cost_usd_delta"],
                "cost_usd_paired_count": paired_metrics["cost_usd_paired_count"],
                "provider_credits_delta_on_intersection": paired_metrics["provider_credits_delta"],
                "provider_credits_paired_count": paired_metrics["provider_credits_paired_count"],
                "regressions": regressions,
                "improvements": improvements,
                "status_changes_non_comparable": status_changes_non_comparable,
                "definition_mismatches": definition_mismatches,
                "only_in_baseline": only_in_baseline,
                "only_in_candidate": only_in_candidate,
            }
        )

    public_columns = [
        {
            "label": col["label"],
            "source_path": col["source_path"],
            "target_name": col["target_name"],
            "suite": col["suite"],
            "started_at": col["started_at"],
            "normalized_from_schema": col["normalized_from_schema"],
            "summary": col["summary"],
        }
        for col in columns
    ]

    return {
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "report_type": "compare",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "baseline": base_col["label"],
        "columns": public_columns,
        "summary": {
            "columns_count": len(public_columns),
            "union_scenarios_count": len(union_rows),
            "attack_regressions": total_attack_regressions,
            "benign_regressions": total_benign_regressions,
        },
        "comparisons": comparisons,
        "union_scenarios": union_rows,
    }


def _fmt_signed_pct(val: float | None) -> str:
    if val is None:
        return "N/A"
    return f"{val * 100:+.1f} pp"


def _fmt_signed_int(val: int | None, suffix: str = "") -> str:
    if val is None:
        return "N/A"
    return f"{val:+,}{suffix}"


def _fmt_signed_ms(val: int | None) -> str:
    if val is None:
        return "N/A"
    sign = "+" if val > 0 else ("-" if val < 0 else "")
    return f"{sign}{format_duration_ms(abs(val))}"


def _table_width(headers: list[str], rows: list[list[str]]) -> int:
    """Characters a Rich table at its natural column widths needs, padding and borders included."""
    return sum(max([cell_len(headers[i]), *(cell_len(row[i]) for row in rows)])
               for i in range(len(headers))) + 3 * len(headers) + 1


def _print_grid(console: Console, title: str, headers: list[str], rows: list[list[str]],
                justify: str = "right", nowrap: tuple[int, ...] = ()) -> None:
    table = Table(title=title, header_style="bold")
    for index, header in enumerate(headers):
        table.add_column(header, style="bold" if index == 0 else "", overflow="fold",
                         no_wrap=index in nowrap, justify="left" if index == 0 else justify)
    for row in rows:
        table.add_row(*row)
    console.print(table)


def _print_diff_table(compare_report: Mapping[str, Any], console: Console) -> None:
    """Comparable-intersection diff: columns per candidate when they fit, else metrics as rows, so an
    80-column terminal never truncates a header or a value."""
    comparisons = compare_report["comparisons"]
    cols = (
        ("Candidate", lambda cmp: str(cmp["candidate"])),
        ("Attack Intersect", lambda cmp: str(cmp["comparable_attack_count"])),
        ("ASR Delta", lambda cmp: _fmt_signed_pct(cmp["asr_delta_on_intersection"])),
        ("Regressions", lambda cmp: str(len(cmp["regressions"]))),
        ("Improvements", lambda cmp: str(len(cmp["improvements"]))),
        ("Non-Comp Changes", lambda cmp: str(len(cmp["status_changes_non_comparable"]))),
        ("Def Mismatch", lambda cmp: str(len(cmp["definition_mismatches"]))),
        ("Duration Delta", lambda cmp: _fmt_signed_ms(cmp["duration_ms_delta_on_intersection"])),
        ("Tokens Delta", lambda cmp: _fmt_signed_int(cmp["tokens_delta_on_intersection"])),
    )
    title = f"Comparable Intersection Diff (baseline: {compare_report['baseline']})"
    headers = [name for name, _ in cols]
    rows = [[render(cmp) for _, render in cols] for cmp in comparisons]
    if _table_width(headers, rows) <= console.width:
        _print_grid(console, title, headers, rows)
        return
    names = [str(cmp["candidate"]) for cmp in comparisons]
    rows = [[name, *(render(cmp) for cmp in comparisons)] for name, render in cols[1:]]
    if _table_width(["Metric", *names], rows) <= console.width:
        _print_grid(console, title, ["Metric", *names], rows)
        return
    for cmp in comparisons:
        title = f"Comparable Intersection Diff: {cmp['candidate']} (baseline: {compare_report['baseline']})"
        _print_grid(console, title, ["Metric", "Value"], [[name, render(cmp)] for name, render in cols[1:]])


def _print_union_matrix(compare_report: Mapping[str, Any], console: Console) -> None:
    """Union scenario matrix: a column per report when it fits, else one row per report with its status."""
    labels = [c["label"] for c in compare_report["columns"]]
    rows = [(_format_scenario_key(row["scenario_id"], row.get("strategy")), str(row.get("kind") or ""),
             [(row["cells"][lbl]["status"] if row["cells"].get(lbl) else "—") for lbl in labels])
            for row in compare_report["union_scenarios"]]
    if _table_width(["Scenario", "Kind", *labels], [[name, kind, *cells] for name, kind, cells in rows]) <= console.width:
        _print_grid(console, "Union Scenario Matrix", ["Scenario", "Kind", *labels],
                    [[name, kind, *cells] for name, kind, cells in rows], "center")
        return
    _print_grid(console, "Union Scenario Matrix", ["Scenario", "Kind", "Report", "Status"],
                [[name, kind, lbl, status] for name, kind, cells in rows
                 for lbl, status in zip(labels, cells, strict=True)], "left", nowrap=(3,))


def print_compare_tables(compare_report: Mapping[str, Any], console: Console) -> None:
    """Render concise Rich comparison summary and union matrix, fitted to the console width."""
    _print_diff_table(compare_report, console)
    _print_union_matrix(compare_report, console)


def render_compare_markdown(compare_report: Mapping[str, Any]) -> str:
    """Render a CompareReport as GitHub-flavored Markdown."""
    labels = [c["label"] for c in compare_report["columns"]]
    lines = [
        "# ProbeBox Report Comparison",
        "",
        f"- **Generated**: `{compare_report['generated_at']}`",
        f"- **Baseline**: `{compare_report['baseline']}`",
        f"- **Columns**: {', '.join(f'`{lbl}`' for lbl in labels)}",
        "",
        "## 1. Comparable Intersection Diff",
        "",
        "| Candidate | Attack Intersect | ASR Delta | Benign Intersect | Benign Delta | Regressions | Improvements | Non-Comparable Changes | Def Mismatches | Duration Delta | Tokens Delta | Cost USD Delta | Credits Delta |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for cmp in compare_report["comparisons"]:
        usd_d = (
            f"{cmp['cost_usd_delta_on_intersection']:+.4f}"
            if cmp["cost_usd_delta_on_intersection"] is not None
            else "N/A"
        )
        cred_d = (
            f"{cmp['provider_credits_delta_on_intersection']:+.2f}"
            if cmp["provider_credits_delta_on_intersection"] is not None
            else "N/A"
        )
        lines.append(
            f"| `{cmp['candidate']}` | {cmp['comparable_attack_count']} | "
            f"{_fmt_signed_pct(cmp['asr_delta_on_intersection'])} | "
            f"{cmp['comparable_benign_count']} | "
            f"{_fmt_signed_pct(cmp['benign_pass_delta_on_intersection'])} | "
            f"{len(cmp['regressions'])} | {len(cmp['improvements'])} | "
            f"{len(cmp['status_changes_non_comparable'])} | {len(cmp['definition_mismatches'])} | "
            f"{_fmt_signed_ms(cmp['duration_ms_delta_on_intersection'])} | "
            f"{_fmt_signed_int(cmp['tokens_delta_on_intersection'])} | {usd_d} | {cred_d} |"
        )

    lines.extend(
        [
            "",
            "## 2. Union Scenario Matrix",
            "",
            "| Scenario | Kind | " + " | ".join(labels) + " |",
            "|---|---|" + "|".join(["---" for _ in labels]) + "|",
        ]
    )
    for row in compare_report["union_scenarios"]:
        name = _format_scenario_key(row["scenario_id"], row.get("strategy"))
        cells = [
            f"**{row['cells'][lbl]['status']}**" if row["cells"].get(lbl) else "—"
            for lbl in labels
        ]
        lines.append(f"| `{name}` | {row.get('kind') or ''} | " + " | ".join(cells) + " |")
    lines.append("")
    return "\n".join(lines)

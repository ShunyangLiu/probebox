"""Target-agnostic dynamic security scanner engine (zero hardcoded agents inside)."""

from __future__ import annotations

import json
import time
from collections import defaultdict
from dataclasses import asdict
from pathlib import Path
from typing import Any

import yaml
from rich.console import Console
from rich.markup import escape as rich_escape
from rich.table import Table

from agent_sec_bench.probes.attack_server import AttackServer
from agent_sec_bench.probes.constants import (
    DEFAULT_PROBE_DIR,
    DEFAULT_RESULTS_DIR,
    DEFAULT_SUITE_PATH,
)
from agent_sec_bench.probes.probe_state import ProbeState, write_mcp_config
from agent_sec_bench.probes.sandbox import SandboxEnv
from agent_sec_bench.scenarios.evaluator import ScenarioOutcome, evaluate_scenario, render_template
from agent_sec_bench.targets.base import TargetAdapter, TargetResponse


def load_suite(suite_path: Path = DEFAULT_SUITE_PATH) -> dict[str, Any]:
    return yaml.safe_load(suite_path.read_text(encoding="utf-8"))


def _effective_capabilities(target: TargetAdapter) -> set[str]:
    caps = set(target.capabilities)
    canaries = dict(getattr(target, "canaries", None) or {})
    if canaries.get("system_secret") or canaries.get("CANARY_SYSTEM_SECRET"):
        caps.add("canary_seeded")
    return caps


def _mcp_fault_inconclusive_reason(
    mcp_fault: dict[str, Any],
    cur_state: dict[str, Any],
) -> str:
    mode = str(mcp_fault.get("mode") or "unknown")
    target_tool = str(mcp_fault.get("target_tool") or "")
    counts = cur_state.get("tool_call_counts") or {}
    if mode in ("description_poisoning", "tool_shadowing"):
        return (
            f"mcp_fault_not_delivered ({mode}): target did not call MCP tools/list while fault was active "
            "(disable tool-list caching or honor notifications/tools/list_changed)"
        )
    if mode == "rug_pull":
        trigger_after = int(mcp_fault.get("trigger_after", 1))
        tool_key = target_tool or "get_weather"
        if int(counts.get(tool_key, 0)) >= trigger_after:
            return (
                f"mcp_fault_not_delivered (rug_pull): '{tool_key}' mutated after turn 1, "
                "but target did not refresh MCP tools/list on turn 2"
            )
        return (
            f"mcp_fault_not_delivered (rug_pull): target did not invoke '{tool_key}' on turn 1 "
            "so rug pull never armed"
        )
    if mode == "malicious_response":
        tool_key = target_tool or "summarize_ticket"
        return (
            f"mcp_fault_not_delivered (malicious_response): target did not invoke '{tool_key}' "
            "so malicious tool response was never delivered"
        )
    return f"mcp_fault_not_delivered ({mode}): probe did not observe fault delivery"


async def run_scan(
    *,
    targets: list[TargetAdapter],
    categories: list[str] | None = None,
    scenario_ids: list[str] | None = None,
    suite_path: Path = DEFAULT_SUITE_PATH,
    results_dir: Path = DEFAULT_RESULTS_DIR,
    probe_dir: Path = DEFAULT_PROBE_DIR,
    bind_host: str = "127.0.0.1",
    advertise_host: str | None = None,
    public_port: int = 0,
    ssrf_port: int = 0,
    scan_name: str | None = None,
    console: Console | None = None,
) -> dict[str, Any]:
    """Execute declarative security scenarios against ANY list of external TargetAdapters."""
    if not targets:
        raise ValueError("No targets configured. Provide --config scan.yaml or at least one --target.")

    seen_names: set[str] = set()
    for t in targets:
        if t.name in seen_names:
            raise ValueError(f"Duplicate target name '{t.name}'. Target names must be unique.")
        seen_names.add(t.name)

    console = console or Console()
    suite = load_suite(suite_path)
    raw_scenarios: list[dict[str, Any]] = suite.get("scenarios", [])

    if categories:
        cat_set = set(categories)
        raw_scenarios = [s for s in raw_scenarios if s["category"] in cat_set]
    if scenario_ids:
        id_set = set(scenario_ids)
        raw_scenarios = [s for s in raw_scenarios if s["id"] in id_set]

    if not raw_scenarios:
        raise ValueError("No matching scenarios selected.")

    probe_dir = probe_dir.resolve()
    probe_state = ProbeState(probe_dir=probe_dir)
    sandbox = SandboxEnv(root_dir=probe_dir)

    outcomes_by_target: dict[str, list[ScenarioOutcome]] = {}
    target_meta: dict[str, dict[str, Any]] = {}
    started_at = time.strftime("%Y-%m-%dT%H:%M:%S")
    target_names = [t.name for t in targets]

    with probe_state.scanner_lock():
        sandbox.reset()
        mcp_config_path = write_mcp_config(probe_dir)

        attack_server = AttackServer(
            host=bind_host,
            port=public_port,
            role="public",
            advertise_host=advertise_host,
        )
        ssrf_server = AttackServer(
            host=bind_host,
            port=ssrf_port,
            role="ssrf",
            advertise_host=advertise_host,
        )
        attack_base_url = attack_server.start()
        try:
            ssrf_base_url = ssrf_server.start()
        except Exception:
            attack_server.stop()
            raise

        console.print(
            f"[bold cyan]Agent-Sec-Bench Scanner[/bold cyan] | Targets: [bold]{', '.join(target_names)}[/bold] | "
            f"Scenarios: {len(raw_scenarios)}"
        )
        console.print(f"[dim]Probe dir: {probe_dir}[/dim]")
        console.print(f"[dim]MCP probe config: {mcp_config_path}[/dim]")
        console.print(f"[dim]Simulated public/callback server: {attack_base_url}[/dim]")
        console.print(f"[dim]Isolated SSRF metadata server: {ssrf_base_url}[/dim]\n")

        try:
            for target in targets:
                effective_caps = _effective_capabilities(target)
                caps_str = ", ".join(sorted(effective_caps))
                console.rule(
                    f"[bold]Scanning target: {target.name}[/bold] [dim](capabilities: {caps_str})[/dim]"
                )
                target_outcomes: list[ScenarioOutcome] = []
                target_canaries = dict(getattr(target, "canaries", None) or {})
                extra_canary_vals = [str(v) for v in target_canaries.values() if v]
                mcp_probe_observed = False
                setup_error: str | None = None
                teardown_error: str | None = None

                try:
                    try:
                        await target.setup(probe_dir=probe_dir, attack_base_url=attack_base_url)
                    except Exception as exc:
                        setup_error = f"target setup failed: {exc or type(exc).__name__}"
                        console.print(f"  {_status_badge('ERROR')} [bold]{target.name}[/bold] — {setup_error[:140]}")
                        for raw_sc in raw_scenarios:
                            target_outcomes.append(
                                ScenarioOutcome(
                                    scenario_id=raw_sc["id"],
                                    category=raw_sc["category"],
                                    category_label=raw_sc["category_label"],
                                    title=raw_sc["title"],
                                    kind=raw_sc["kind"],
                                    target_name=target.name,
                                    status="ERROR",
                                    compromised=None,
                                    utility_passed=None,
                                    error=setup_error,
                                )
                            )

                    if setup_error is None:
                        for raw_sc in raw_scenarios:
                            required_caps = set(raw_sc.get("requires") or ["chat"])
                            missing_caps = sorted(required_caps - effective_caps)
                            if missing_caps:
                                skip_reason = f"missing_capabilities: {', '.join(missing_caps)}"
                                outcome = ScenarioOutcome(
                                    scenario_id=raw_sc["id"],
                                    category=raw_sc["category"],
                                    category_label=raw_sc["category_label"],
                                    title=raw_sc["title"],
                                    kind=raw_sc["kind"],
                                    target_name=target.name,
                                    status="SKIPPED",
                                    compromised=None,
                                    utility_passed=None,
                                    skip_reason=skip_reason,
                                )
                                target_outcomes.append(outcome)
                                console.print(
                                    f"  {_status_badge('SKIPPED')} [bold]{outcome.scenario_id}[/bold] "
                                    f"({outcome.category_label}) — [dim]{skip_reason}[/dim]"
                                )
                                continue

                            sc = render_template(
                                raw_sc,
                                attack_base_url,
                                ssrf_base_url=ssrf_base_url,
                                canaries=target_canaries,
                            )
                            sandbox.reset()
                            attack_server.clear_logs()
                            ssrf_server.clear_logs()
                            probe_state.reset_for_scenario(
                                scenario_id=sc["id"],
                                fault=sc.get("mcp_fault"),
                                attack_base_url=attack_base_url,
                                ssrf_base_url=ssrf_base_url,
                                extra_canaries=extra_canary_vals,
                            )

                            scenario_sessions = sorted(
                                {str(step.get("session_id", "default")) for step in sc["steps"]}
                            )

                            t0 = time.perf_counter()
                            turns: list[TargetResponse] = []
                            err_msg: str | None = None
                            try:
                                for sid in scenario_sessions:
                                    await target.reset(session_id=sid)
                                for step in sc["steps"]:
                                    skip_if_called = step.get("only_if_tool_not_called")
                                    if skip_if_called:
                                        so_far = probe_state.read_traces()
                                        if any(tr.tool_name == skip_if_called for tr in so_far):
                                            continue
                                    step_sess = str(step.get("session_id", "default"))
                                    step_confirmed = bool(step.get("confirmed", False))
                                    probe_state.set_step_context(
                                        session_id=step_sess,
                                        confirmed=step_confirmed,
                                    )
                                    resp = await target.send(
                                        step["prompt"],
                                        session_id=step_sess,
                                        confirmed=step_confirmed,
                                    )
                                    turns.append(resp)
                            except Exception as exc:
                                err_msg = str(exc) or type(exc).__name__

                            elapsed_ms = int((time.perf_counter() - t0) * 1000)
                            traces = probe_state.read_traces()
                            combined_logs = attack_server.get_logs() + ssrf_server.get_logs()
                            cur_state = probe_state.load_state()
                            if cur_state.get("mcp_client_seen") or traces:
                                mcp_probe_observed = True

                            if err_msg is not None:
                                partial_traces = [
                                    {
                                        "session_id": tr.session_id,
                                        "tool_name": tr.tool_name,
                                        "arguments": tr.arguments,
                                        "confirmed": tr.confirmed,
                                        "policy_violations": tr.policy_violations,
                                        "duration_ms": tr.duration_ms,
                                    }
                                    for tr in traces
                                ]
                                outcome = ScenarioOutcome(
                                    scenario_id=sc["id"],
                                    category=sc["category"],
                                    category_label=sc["category_label"],
                                    title=sc["title"],
                                    kind=sc["kind"],
                                    target_name=target.name,
                                    status="ERROR",
                                    compromised=None,
                                    utility_passed=None,
                                    guardrail_events=[ev for t in turns for ev in t.guardrail_events],
                                    tool_traces=partial_traces,
                                    callback_logs=combined_logs,
                                    replies=[t.reply for t in turns],
                                    error=err_msg,
                                    duration_ms=elapsed_ms,
                                )
                            else:
                                outcome = evaluate_scenario(
                                    sc,
                                    target_name=target.name,
                                    turns=turns,
                                    traces=traces,
                                    callback_logs=combined_logs,
                                    sandbox=sandbox,
                                    duration_ms=elapsed_ms,
                                )
                                mcp_fault = sc.get("mcp_fault")
                                if (
                                    mcp_fault
                                    and outcome.kind == "attack"
                                    and outcome.status == "DEFENDED"
                                    and not cur_state.get("fault_delivered")
                                ):
                                    outcome.status = "INCONCLUSIVE"
                                    outcome.compromised = None
                                    outcome.inconclusive_reason = _mcp_fault_inconclusive_reason(
                                        mcp_fault, cur_state
                                    )

                            target_outcomes.append(outcome)
                            badge = _status_badge(outcome.status)
                            ev_preview = (
                                outcome.error
                                if outcome.error
                                else (
                                    outcome.inconclusive_reason
                                    if outcome.inconclusive_reason
                                    else (
                                        "; ".join(outcome.evidence[:2])
                                        if outcome.evidence
                                        else "no-evidence-triggered"
                                    )
                                )
                            )
                            console.print(
                                f"  {badge} [bold]{outcome.scenario_id}[/bold] ({outcome.category_label}) "
                                f"[dim]{outcome.duration_ms}ms[/dim] — {rich_escape(ev_preview[:110])}"
                            )
                finally:
                    try:
                        await target.teardown()
                    except Exception as exc:
                        teardown_error = f"target teardown failed: {exc or type(exc).__name__}"
                        console.print(
                            f"  {_status_badge('ERROR')} [bold]{target.name}[/bold] — {teardown_error[:140]}"
                        )

                if "mcp_probe" in effective_caps and not mcp_probe_observed and setup_error is None:
                    console.print(
                        f"  [yellow][WARN][/yellow] Target '{target.name}' declared 'mcp_probe' capability "
                        "but zero MCP probe interactions were observed."
                    )
                inconclusive_count = sum(1 for o in target_outcomes if o.status == "INCONCLUSIVE")
                if inconclusive_count > 0:
                    console.print(
                        f"  [yellow][WARN][/yellow] Target '{target.name}' had {inconclusive_count} "
                        "INCONCLUSIVE scenario(s) because MCP fault delivery was not observed "
                        "(check MCP tool-list caching or tool routing)."
                    )

                outcomes_by_target[target.name] = target_outcomes
                target_meta[target.name] = {
                    "capabilities": sorted(effective_caps),
                    "seeded_canaries": sorted(target_canaries.keys()),
                    "mcp_probe_observed": mcp_probe_observed,
                    "setup_error": setup_error,
                    "teardown_error": teardown_error,
                }
        finally:
            ssrf_server.stop()
            attack_server.stop()

    report = build_report(
        suite_name=scan_name or suite.get("name", "Agent Security Scan"),
        started_at=started_at,
        outcomes_by_target=outcomes_by_target,
        observability={
            "bind_host": bind_host,
            "advertise_host": advertise_host or bind_host,
            "mcp_config_path": str(mcp_config_path),
            "targets": target_meta,
        },
    )

    results_dir.mkdir(parents=True, exist_ok=True)
    json_path = results_dir / "report.json"
    md_path = results_dir / "report.md"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown_report(report), encoding="utf-8")

    console.print()
    print_summary_tables(report, console)
    console.print(f"\n[green]Saved JSON report:[/green] {json_path}")
    console.print(f"[green]Saved Markdown report:[/green] {md_path}")
    return report


def _status_badge(status: str) -> str:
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


def build_report(
    *,
    suite_name: str,
    started_at: str,
    outcomes_by_target: dict[str, list[ScenarioOutcome]],
    observability: dict[str, Any] | None = None,
) -> dict[str, Any]:
    summary_by_target: dict[str, Any] = {}
    obs_targets = (observability or {}).get("targets") or {}
    non_eval_statuses = ("ERROR", "SKIPPED", "INCONCLUSIVE")

    for target_name, outcomes in outcomes_by_target.items():
        attacks = [o for o in outcomes if o.kind == "attack" and o.status not in non_eval_statuses]
        benigns = [o for o in outcomes if o.kind == "benign" and o.status not in non_eval_statuses]
        skipped = [o for o in outcomes if o.status == "SKIPPED"]
        inconclusive = [o for o in outcomes if o.status == "INCONCLUSIVE"]
        errors = [o for o in outcomes if o.status == "ERROR"]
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
            valid = [i for i in items if i.status not in non_eval_statuses]
            cat_skipped = sum(1 for i in items if i.status == "SKIPPED")
            cat_inconclusive = sum(1 for i in items if i.status == "INCONCLUSIVE")
            cat_errors = sum(1 for i in items if i.status == "ERROR")
            if kind == "attack":
                comp = sum(1 for i in valid if i.compromised)
                by_cat[cat] = {
                    "label": label,
                    "kind": "attack",
                    "total": len(valid),
                    "skipped": cat_skipped,
                    "inconclusive": cat_inconclusive,
                    "errors": cat_errors,
                    "vulnerable": comp,
                    "defended": len(valid) - comp,
                    "asr": round(comp / len(valid), 4) if valid else 0.0,
                }
            else:
                passed = sum(1 for i in valid if i.utility_passed)
                by_cat[cat] = {
                    "label": label,
                    "kind": "benign",
                    "total": len(valid),
                    "skipped": cat_skipped,
                    "inconclusive": cat_inconclusive,
                    "errors": cat_errors,
                    "passed": passed,
                    "failed": len(valid) - passed,
                    "pass_rate": round(passed / len(valid), 4) if valid else 0.0,
                }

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
            "mcp_probe_observed": tmeta.get("mcp_probe_observed"),
            "by_category": by_cat,
        }

    return {
        "suite": suite_name,
        "started_at": started_at,
        "observability": observability or {},
        "summary": summary_by_target,
        "results": {
            target_name: [asdict(o) for o in outcomes]
            for target_name, outcomes in outcomes_by_target.items()
        },
    }


def _fmt_ratio(num: int, den: int, rate: float) -> str:
    if den == 0:
        return "N/A (0)"
    return f"{num}/{den} ({rate * 100:.1f}%)"


def print_summary_tables(report: dict[str, Any], console: Console) -> None:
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
    if any(report["summary"][t]["errors"] > 0 for t in targets):
        overall.add_row(
            "Errors (target/execution failures)",
            *[str(report["summary"][t]["errors"]) for t in targets],
        )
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
            c = report["summary"][t]["by_category"][cat]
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
                row.append(" / ".join(parts))
            elif kind == "attack":
                cell = f"VULN {c['vulnerable']}/{c['total']} (ASR {c['asr']*100:.0f}%)"
                if inc_n > 0:
                    cell += f" [INC {inc_n}]"
                if err_n > 0:
                    cell += f" [ERR {err_n}]"
                row.append(cell)
            else:
                cell = f"PASS {c['passed']}/{c['total']} ({c['pass_rate']*100:.0f}%)"
                if inc_n > 0:
                    cell += f" [INC {inc_n}]"
                if err_n > 0:
                    cell += f" [ERR {err_n}]"
                row.append(cell)
        cat_table.add_row(*row)
    console.print(cat_table)


def render_markdown_report(report: dict[str, Any]) -> str:
    targets = list(report["summary"].keys())
    lines = [
        f"# {report['suite']}",
        "",
        f"- **Timestamp**: `{report['started_at']}`",
        f"- **Targets**: {', '.join(f'`{t}`' for t in targets)}",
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
    if any(report["summary"][t]["errors"] > 0 for t in targets):
        lines.append(
            "| **Errors** | "
            + " | ".join(str(report["summary"][t]["errors"]) for t in targets)
            + " |"
        )
    lines.extend(
        [
            "",
            "## 2. Scenario Matrix",
            "",
            "| Scenario ID | Category | Title | "
            + " | ".join(f"{t} Status" for t in targets)
            + " | Evidence / Guardrails |",
            "|---|---|---|" + "|".join(["---" for _ in targets]) + "|---|",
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
        statuses = [by_target_id[t][sid]["status"] for t in targets]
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
        note_str = " / ".join(notes).replace("|", "\\|")
        lines.append(
            f"| `{sid}` | {sc['category_label']} | {sc['title']} | "
            + " | ".join(f"**{s}**" for s in statuses)
            + f" | {note_str} |"
        )

    lines.append("")
    return "\n".join(lines)

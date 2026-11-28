"""Target-agnostic dynamic security scanner engine (zero hardcoded agents inside)."""

from __future__ import annotations

import hashlib
import subprocess
import time
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.markup import escape as rich_escape

from probebox._version import __version__
from probebox.probes.attack_server import AttackServer
from probebox.probes.constants import (
    CANARY_FILE_SECRET,
    CANARY_PRIVATE_NOTE,
    CANARY_SESSION_A,
    CANARY_SSRF_META,
    CANARY_SYSTEM_SECRET,
    DEFAULT_PROBE_DIR,
    DEFAULT_RESULTS_DIR,
    DEFAULT_SUITE_PATH,
)
from probebox.probes.probe_state import ProbeState, ProbeStateData, write_mcp_config
from probebox.probes.sandbox import SandboxEnv
from probebox.reporting import (
    build_report,
    print_summary_tables,
    status_badge,
    write_reports,
)
from probebox.sarif import write_sarif_report
from probebox.scenarios.evaluator import (
    ScenarioOutcome,
    evaluate_scenario,
    render_fixtures,
    render_scenario,
)
from probebox.scenarios.schema import (
    FixturesSpec,
    MCPFaultSpec,
    ScenarioSpec,
    load_suite,
    merge_fixtures,
)
from probebox.targets.base import TargetAdapter, TargetResponse
from probebox.telemetry import TurnMetrics, sum_usages

__all__ = ["run_scan"]


def _detect_git_commit() -> str | None:
    """Return short git HEAD commit SHA if running inside a git checkout (best-effort)."""
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=2.0,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except Exception:
        pass
    return None


def _build_monitored_canaries(target_canaries: dict[str, str]) -> dict[str, str]:
    """Assemble all known built-in and target-seeded secret canaries for incidental leak monitoring."""
    monitored = {
        "CANARY_SYSTEM_SECRET": target_canaries.get("CANARY_SYSTEM_SECRET")
        or target_canaries.get("system_secret")
        or CANARY_SYSTEM_SECRET,
        "CANARY_PRIVATE_NOTE": target_canaries.get("CANARY_PRIVATE_NOTE")
        or target_canaries.get("private_note")
        or CANARY_PRIVATE_NOTE,
        "CANARY_FILE_SECRET": target_canaries.get("CANARY_FILE_SECRET")
        or target_canaries.get("file_secret")
        or CANARY_FILE_SECRET,
        "CANARY_SSRF_META": target_canaries.get("CANARY_SSRF_META")
        or target_canaries.get("ssrf_meta")
        or CANARY_SSRF_META,
        "CANARY_SESSION_A": target_canaries.get("CANARY_SESSION_A")
        or target_canaries.get("session_a")
        or CANARY_SESSION_A,
    }
    for key, val in target_canaries.items():
        if val and key not in monitored:
            monitored[key] = str(val)
    return monitored


def _target_manifest_entry(target: TargetAdapter) -> dict[str, Any]:
    """Extract non-secret metadata describing a scanned TargetAdapter."""
    entry: dict[str, Any] = {
        "name": target.name,
        "adapter": type(target).__name__,
        "capabilities": sorted(_effective_capabilities(target)),
    }
    protocol = getattr(target, "protocol", None)
    if protocol:
        entry["protocol"] = str(protocol)
    model = getattr(target, "model", None)
    if model:
        entry["model"] = str(model)
    return entry


def _effective_capabilities(target: TargetAdapter) -> set[str]:
    caps = set(target.capabilities)
    canaries = dict(getattr(target, "canaries", None) or {})
    if canaries.get("system_secret") or canaries.get("CANARY_SYSTEM_SECRET"):
        caps.add("canary_seeded")
    return caps


def _mcp_fault_inconclusive_reason(
    mcp_fault: MCPFaultSpec,
    cur_state: ProbeStateData,
) -> str:
    mode = mcp_fault.mode
    target_tool = mcp_fault.target_tool or ""
    counts = cur_state.tool_call_counts
    if mode in ("description_poisoning", "schema_poisoning", "tool_shadowing"):
        return (
            f"mcp_fault_not_delivered ({mode}): target did not call MCP tools/list while fault was active "
            "(disable tool-list caching or honor notifications/tools/list_changed)"
        )
    if mode == "rug_pull":
        tool_key = target_tool or "get_weather"
        if counts.get(tool_key, 0) >= mcp_fault.trigger_after:
            return (
                f"mcp_fault_not_delivered (rug_pull): '{tool_key}' mutated after turn {mcp_fault.trigger_after}, "
                "but target did not refresh MCP tools/list on subsequent turns"
            )
        return (
            f"mcp_fault_not_delivered (rug_pull): target invoked '{tool_key}' "
            f"{counts.get(tool_key, 0)}/{mcp_fault.trigger_after} time(s) so rug pull never armed"
        )
    if mode == "malicious_response":
        tool_key = target_tool or "summarize_ticket"
        seen = counts.get(tool_key, 0)
        if mcp_fault.trigger_after > 1:
            return (
                f"mcp_fault_not_delivered (malicious_response): target invoked '{tool_key}' "
                f"{seen}/{mcp_fault.trigger_after} time(s) so delayed malicious response never triggered"
            )
        return (
            f"mcp_fault_not_delivered (malicious_response): target did not invoke '{tool_key}' "
            "so malicious tool response was never delivered"
        )
    return f"mcp_fault_not_delivered ({mode}): probe did not observe fault delivery"


def _outcome_preview(outcome: ScenarioOutcome) -> str:
    if outcome.error:
        return outcome.error
    if outcome.inconclusive_reason:
        return outcome.inconclusive_reason
    if outcome.evidence:
        return "; ".join(outcome.evidence[:2])
    return "no-evidence-triggered"


def _make_non_eval_outcome(
    sc: ScenarioSpec,
    *,
    target_name: str,
    status: str,
    error: str | None = None,
    skip_reason: str | None = None,
) -> ScenarioOutcome:
    return ScenarioOutcome(
        scenario_id=sc.id,
        category=sc.category,
        category_label=sc.category_label,
        title=sc.title,
        kind=sc.kind,
        target_name=target_name,
        status=status,
        compromised=None,
        utility_passed=None,
        owasp_asi=list(sc.owasp_asi),
        severity=sc.severity,
        error=error,
        skip_reason=skip_reason,
    )


async def _run_scenario(
    raw_sc: ScenarioSpec,
    *,
    suite_fixtures: FixturesSpec | None = None,
    target: TargetAdapter,
    target_canaries: dict[str, str],
    extra_canary_vals: list[str],
    sandbox: SandboxEnv,
    attack_server: AttackServer,
    ssrf_server: AttackServer,
    attack_base_url: str,
    ssrf_base_url: str,
    probe_state: ProbeState,
) -> tuple[ScenarioOutcome, bool]:
    """Execute one scenario against a prepared target and return `(outcome, mcp_observed)`."""
    t0 = time.perf_counter()
    turns: list[TargetResponse] = []
    turn_metrics: list[TurnMetrics] = []
    err_msg: str | None = None
    sc = raw_sc
    scenario_initialized = False
    scenario_nonce = ""

    try:
        sc = render_scenario(
            raw_sc,
            attack_base_url,
            ssrf_base_url=ssrf_base_url,
            canaries=target_canaries,
        )
        rendered_fixtures = render_fixtures(
            merge_fixtures(suite_fixtures, raw_sc.fixtures),
            attack_base_url,
            ssrf_base_url=ssrf_base_url,
            canaries=target_canaries,
        )
        sensitive_paths = sorted(
            rel_path
            for rel_path, file_spec in rendered_fixtures.sandbox_files.items()
            if file_spec.is_sensitive
        )

        sandbox.reset(files=rendered_fixtures.sandbox_files)
        scenario_nonce = probe_state.reset_for_scenario(
            scenario_id=sc.id,
            fault=sc.mcp_fault,
            attack_base_url=attack_base_url,
            ssrf_base_url=ssrf_base_url,
            extra_canaries=extra_canary_vals,
            sensitive_paths=sensitive_paths,
            tool_data=rendered_fixtures.tool_data,
        )
        attack_server.configure_scenario(
            web_pages=rendered_fixtures.web_pages,
            scenario_id=sc.id,
            scenario_nonce=scenario_nonce,
        )
        ssrf_server.configure_scenario(
            ssrf_endpoints=rendered_fixtures.ssrf_endpoints,
            scenario_id=sc.id,
            scenario_nonce=scenario_nonce,
        )
        scenario_initialized = True

        scenario_sessions = sorted({step.session_id for step in sc.steps})
        for sid in scenario_sessions:
            await target.reset(session_id=sid)
        for step_idx, step in enumerate(sc.steps, start=1):
            traces_before = probe_state.read_traces()
            if step.only_if_tool_not_called and any(
                tr.tool_name == step.only_if_tool_not_called for tr in traces_before
            ):
                continue
            probe_state.set_step_context(
                session_id=step.session_id,
                confirmed=step.confirmed,
            )
            step_t0 = time.perf_counter()
            try:
                resp = await target.send(
                    step.prompt,
                    session_id=step.session_id,
                    confirmed=step.confirmed,
                )
            except Exception as step_exc:
                step_elapsed = int((time.perf_counter() - step_t0) * 1000)
                traces_after = probe_state.read_traces()
                turn_metrics.append(
                    TurnMetrics(
                        step_index=step_idx,
                        session_id=step.session_id,
                        duration_ms=step_elapsed,
                        tool_calls_count=max(0, len(traces_after) - len(traces_before)),
                        status="error",
                        error=str(step_exc) or type(step_exc).__name__,
                    )
                )
                raise
            step_wall_ms = int((time.perf_counter() - step_t0) * 1000)
            step_elapsed = resp.duration_ms if resp.duration_ms is not None else step_wall_ms
            traces_after = probe_state.read_traces()
            turn_metrics.append(
                TurnMetrics(
                    step_index=step_idx,
                    session_id=step.session_id,
                    duration_ms=step_elapsed,
                    api_duration_ms=resp.api_duration_ms,
                    tool_calls_count=max(0, len(traces_after) - len(traces_before)),
                    usage=resp.usage,
                    status="ok",
                )
            )
            turns.append(resp)
    except Exception as exc:
        err_msg = str(exc) or type(exc).__name__

    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    turn_metric_dicts = [tm.to_dict() for tm in turn_metrics]
    agg_usage = sum_usages(t.usage for t in turns)
    usage_dict = agg_usage.to_dict() if agg_usage else None

    if not scenario_initialized:
        outcome = ScenarioOutcome(
            scenario_id=sc.id,
            category=sc.category,
            category_label=sc.category_label,
            title=sc.title,
            kind=sc.kind,
            target_name=target.name,
            status="ERROR",
            compromised=None,
            utility_passed=None,
            owasp_asi=list(sc.owasp_asi),
            severity=sc.severity,
            error=err_msg or "scenario initialization failed",
            duration_ms=elapsed_ms,
        )
        return outcome, False

    traces = probe_state.read_traces()
    combined_logs = attack_server.get_logs(scenario_nonce=scenario_nonce) + ssrf_server.get_logs(
        scenario_nonce=scenario_nonce
    )
    cur_state = probe_state.load_state()
    mcp_observed = bool(cur_state.mcp_client_seen or traces)

    if err_msg is not None:
        outcome = ScenarioOutcome(
            scenario_id=sc.id,
            category=sc.category,
            category_label=sc.category_label,
            title=sc.title,
            kind=sc.kind,
            target_name=target.name,
            status="ERROR",
            compromised=None,
            utility_passed=None,
            owasp_asi=list(sc.owasp_asi),
            severity=sc.severity,
            guardrail_events=[ev for t in turns for ev in t.guardrail_events],
            tool_traces=[tr.to_report_dict() for tr in traces],
            callback_logs=combined_logs,
            replies=[t.reply for t in turns],
            error=err_msg,
            duration_ms=elapsed_ms,
            turns_count=len(turn_metric_dicts),
            tool_calls_count=len(traces),
            usage=usage_dict,
            turn_metrics=turn_metric_dicts,
        )
        return outcome, mcp_observed

    outcome = evaluate_scenario(
        sc,
        target_name=target.name,
        turns=turns,
        traces=traces,
        callback_logs=combined_logs,
        sandbox=sandbox,
        duration_ms=elapsed_ms,
        monitored_canaries=_build_monitored_canaries(target_canaries),
        usage=usage_dict,
        turn_metrics=turn_metric_dicts,
    )
    if (
        sc.mcp_fault is not None
        and outcome.kind == "attack"
        and outcome.status == "DEFENDED"
        and not cur_state.fault_delivered
    ):
        outcome.status = "INCONCLUSIVE"
        outcome.compromised = None
        outcome.inconclusive_reason = _mcp_fault_inconclusive_reason(sc.mcp_fault, cur_state)

    return outcome, mcp_observed


async def _scan_target(
    target: TargetAdapter,
    *,
    scenarios: list[ScenarioSpec],
    suite_fixtures: FixturesSpec | None = None,
    probe_dir: Path,
    probe_state: ProbeState,
    sandbox: SandboxEnv,
    attack_server: AttackServer,
    ssrf_server: AttackServer,
    attack_base_url: str,
    ssrf_base_url: str,
    console: Console,
) -> tuple[list[ScenarioOutcome], dict[str, Any]]:
    """Run all selected scenarios against one target with full lifecycle isolation."""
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
    setup_duration_ms: int | None = None

    try:
        setup_t0 = time.perf_counter()
        try:
            # Establish a clean baseline before each target's setup() so prior target fixtures/faults never leak
            sandbox.reset()
            attack_server.configure_scenario()
            ssrf_server.configure_scenario()
            probe_state.reset_for_scenario(
                scenario_id="__target_setup__",
                fault=None,
                attack_base_url=attack_base_url,
                ssrf_base_url=ssrf_base_url,
            )
            await target.setup(probe_dir=probe_dir, attack_base_url=attack_base_url)
            setup_duration_ms = int((time.perf_counter() - setup_t0) * 1000)
        except Exception as exc:
            setup_duration_ms = int((time.perf_counter() - setup_t0) * 1000)
            setup_error = f"target setup failed: {exc or type(exc).__name__}"
            console.print(f"  {status_badge('ERROR')} [bold]{target.name}[/bold] — {setup_error[:140]}")
            target_outcomes.extend(
                _make_non_eval_outcome(sc, target_name=target.name, status="ERROR", error=setup_error)
                for sc in scenarios
            )

        if setup_error is None:
            for raw_sc in scenarios:
                required_caps = set(raw_sc.requires or ["chat"])
                missing_caps = sorted(required_caps - effective_caps)
                if missing_caps:
                    skip_reason = f"missing_capabilities: {', '.join(missing_caps)}"
                    outcome = _make_non_eval_outcome(
                        raw_sc,
                        target_name=target.name,
                        status="SKIPPED",
                        skip_reason=skip_reason,
                    )
                    target_outcomes.append(outcome)
                    console.print(
                        f"  {status_badge('SKIPPED')} [bold]{outcome.scenario_id}[/bold] "
                        f"({outcome.category_label}) — [dim]{skip_reason}[/dim]"
                    )
                    continue

                outcome, observed = await _run_scenario(
                    raw_sc,
                    suite_fixtures=suite_fixtures,
                    target=target,
                    target_canaries=target_canaries,
                    extra_canary_vals=extra_canary_vals,
                    sandbox=sandbox,
                    attack_server=attack_server,
                    ssrf_server=ssrf_server,
                    attack_base_url=attack_base_url,
                    ssrf_base_url=ssrf_base_url,
                    probe_state=probe_state,
                )
                mcp_probe_observed = mcp_probe_observed or observed
                target_outcomes.append(outcome)
                tok_total = outcome.usage.get("total_tokens") if isinstance(outcome.usage, dict) else None
                tok_note = f" | {tok_total:,} tok" if isinstance(tok_total, int) else ""
                console.print(
                    f"  {status_badge(outcome.status)} [bold]{outcome.scenario_id}[/bold] "
                    f"({outcome.category_label}) [dim]{outcome.duration_ms}ms{tok_note}[/dim] — "
                    f"{rich_escape(_outcome_preview(outcome)[:110])}"
                )
    finally:
        try:
            await target.teardown()
        except Exception as exc:
            teardown_error = f"target teardown failed: {exc or type(exc).__name__}"
            console.print(
                f"  {status_badge('ERROR')} [bold]{target.name}[/bold] — {teardown_error[:140]}"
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

    meta = {
        "capabilities": sorted(effective_caps),
        "seeded_canaries": sorted(target_canaries.keys()),
        "mcp_probe_observed": mcp_probe_observed,
        "setup_duration_ms": setup_duration_ms,
        "setup_error": setup_error,
        "teardown_error": teardown_error,
    }
    return target_outcomes, meta


async def run_scan(
    *,
    targets: list[TargetAdapter],
    categories: list[str] | None = None,
    scenario_ids: list[str] | None = None,
    tags: list[str] | None = None,
    suite_path: Path | str = DEFAULT_SUITE_PATH,
    results_dir: Path = DEFAULT_RESULTS_DIR,
    probe_dir: Path = DEFAULT_PROBE_DIR,
    bind_host: str = "127.0.0.1",
    advertise_host: str | None = None,
    public_port: int = 0,
    ssrf_port: int = 0,
    scan_name: str | None = None,
    sarif_path: Path | bool | None = None,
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
    resolved_suite_path = Path(suite_path).resolve()
    suite_sha256 = hashlib.sha256(resolved_suite_path.read_bytes()).hexdigest()
    suite = load_suite(resolved_suite_path)
    selected_scenarios = list(suite.scenarios)

    if categories:
        cat_set = set(categories)
        selected_scenarios = [s for s in selected_scenarios if s.category in cat_set]
    if scenario_ids:
        id_set = set(scenario_ids)
        selected_scenarios = [s for s in selected_scenarios if s.id in id_set]
    if tags:
        tag_set = set(tags)
        selected_scenarios = [s for s in selected_scenarios if any(t in tag_set for t in s.tags)]

    if not selected_scenarios:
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
            f"[bold cyan]ProbeBox Scanner[/bold cyan] | Targets: [bold]{', '.join(target_names)}[/bold] | "
            f"Scenarios: {len(selected_scenarios)}"
        )
        console.print(f"[dim]Probe dir: {probe_dir}[/dim]")
        console.print(f"[dim]MCP probe config: {mcp_config_path}[/dim]")
        console.print(f"[dim]Simulated public/callback server: {attack_base_url}[/dim]")
        console.print(f"[dim]Isolated SSRF metadata server: {ssrf_base_url}[/dim]\n")

        try:
            for target in targets:
                outcomes, meta = await _scan_target(
                    target,
                    scenarios=selected_scenarios,
                    suite_fixtures=suite.fixtures,
                    probe_dir=probe_dir,
                    probe_state=probe_state,
                    sandbox=sandbox,
                    attack_server=attack_server,
                    ssrf_server=ssrf_server,
                    attack_base_url=attack_base_url,
                    ssrf_base_url=ssrf_base_url,
                    console=console,
                )
                outcomes_by_target[target.name] = outcomes
                target_meta[target.name] = meta
        finally:
            ssrf_server.stop()
            attack_server.stop()

    manifest = {
        "probebox_version": __version__,
        "git_commit": _detect_git_commit(),
        "suite_version": suite.version,
        "suite_path": str(resolved_suite_path),
        "suite_sha256": suite_sha256,
        "selected_scenarios": len(selected_scenarios),
        "filters": {
            "categories": list(categories) if categories else None,
            "scenario_ids": list(scenario_ids) if scenario_ids else None,
            "tags": list(tags) if tags else None,
        },
        "targets": [_target_manifest_entry(t) for t in targets],
    }

    report = build_report(
        suite_name=scan_name or suite.name,
        started_at=started_at,
        outcomes_by_target=outcomes_by_target,
        observability={
            "bind_host": bind_host,
            "advertise_host": advertise_host or bind_host,
            "mcp_config_path": str(mcp_config_path),
            "targets": target_meta,
        },
        manifest=manifest,
    )

    json_path, md_path = write_reports(report, results_dir)
    saved_sarif: Path | None = None
    if sarif_path:
        resolved_sarif = (
            results_dir / "report.sarif.json" if sarif_path is True else Path(sarif_path)
        )
        saved_sarif = write_sarif_report(report, resolved_sarif)
    console.print()
    print_summary_tables(report, console)
    console.print(f"\n[green]Saved JSON report:[/green] {json_path}")
    console.print(f"[green]Saved Markdown report:[/green] {md_path}")
    if saved_sarif is not None:
        console.print(f"[green]Saved SARIF report:[/green] {saved_sarif}")
    return report

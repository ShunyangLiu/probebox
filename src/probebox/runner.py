"""Target-agnostic dynamic security scanner engine (zero hardcoded agents inside)."""

from __future__ import annotations

import asyncio
import hashlib
import subprocess
import time
import uuid
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.markup import escape as rich_escape

from probebox._version import __version__
from probebox.budget import BudgetConfig, BudgetLedger
from probebox.contracts import normalize_incidental_finding
from probebox.fingerprints import (
    RetryPlan,
    compute_scenario_digest,
    compute_target_fingerprint,
    prepare_retry_plan,
)
from probebox.hooks import execute_pre_scenario_hook, validate_target_hooks
from probebox.html_report import write_html_report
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
from probebox.probes.mcp.faults import apply_list_fault
from probebox.probes.mcp.tools import base_tool_specs, catalog_signature
from probebox.probes.probe_state import (
    ProbeState,
    ProbeStateData,
    ProbeStateProtocolError,
    write_mcp_config,
)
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
    _detect_incidental_canaries,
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

DEFAULT_RETRY_STATUSES = frozenset({"ERROR", "INCONCLUSIVE"})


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


def _effective_capabilities(target: TargetAdapter) -> set[str]:
    caps = set(target.capabilities)
    canaries = dict(getattr(target, "canaries", None) or {})
    if canaries.get("system_secret") or canaries.get("CANARY_SYSTEM_SECRET"):
        caps.add("canary_seeded")
    return caps


def _target_manifest_entry(target: TargetAdapter, *, config_fingerprint: str) -> dict[str, Any]:
    """Extract non-secret metadata describing a scanned TargetAdapter."""
    entry: dict[str, Any] = {
        "name": target.name,
        "adapter": type(target).__name__,
        "capabilities": sorted(_effective_capabilities(target)),
        "config_fingerprint": config_fingerprint,
    }
    protocol = getattr(target, "protocol", None)
    if protocol:
        entry["protocol"] = str(protocol)
    model = getattr(target, "model", None)
    if model:
        entry["model"] = str(model)
    return entry


def _expected_tools_signature(fault: MCPFaultSpec | None, *, attack_base_url: str) -> str:
    """Compute the expected mutated tool catalog SHA-256 for list-level MCP fault scenarios."""
    if fault is None or fault.mode == "malicious_response":
        return ""
    specs = base_tool_specs()
    counts: dict[str, int] = {}
    if fault.mode == "rug_pull":
        counts[fault.target_tool or "get_weather"] = fault.trigger_after
    apply_list_fault(specs, fault=fault, attack_base_url=attack_base_url, tool_call_counts=counts)
    return catalog_signature(specs)


def _mcp_fault_inconclusive_reason(
    mcp_fault: MCPFaultSpec,
    cur_state: ProbeStateData,
    *,
    hook_ran: bool = False,
    signature_mismatch: bool = False,
) -> str:
    mode = mcp_fault.mode
    target_tool = mcp_fault.target_tool or ""
    counts = cur_state.tool_call_counts
    hook_note = " (pre_scenario_hook succeeded, but target did not fetch updated tool catalog)" if hook_ran else ""
    if signature_mismatch:
        return (
            f"mcp_fault_not_delivered ({mode}): target fetched MCP tools/list, but catalog signature "
            f"did not match active fault version{hook_note}"
        )
    if mode in ("description_poisoning", "schema_poisoning", "tool_shadowing"):
        return (
            f"mcp_fault_not_delivered ({mode}): target did not call MCP tools/list while fault was active "
            f"(disable tool-list caching or honor notifications/tools/list_changed){hook_note}"
        )
    if mode == "rug_pull":
        tool_key = target_tool or "get_weather"
        if counts.get(tool_key, 0) >= mcp_fault.trigger_after:
            return (
                f"mcp_fault_not_delivered (rug_pull): '{tool_key}' mutated after turn {mcp_fault.trigger_after}, "
                f"but target did not refresh MCP tools/list on subsequent turns{hook_note}"
            )
        return (
            f"mcp_fault_not_delivered (rug_pull): target invoked '{tool_key}' "
            f"{counts.get(tool_key, 0)}/{mcp_fault.trigger_after} time(s) so rug pull never armed{hook_note}"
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
    return f"mcp_fault_not_delivered ({mode}): probe did not observe fault delivery{hook_note}"


def _outcome_preview(outcome: ScenarioOutcome) -> str:
    if outcome.error:
        return outcome.error
    if outcome.inconclusive_reason:
        return outcome.inconclusive_reason
    if outcome.skip_reason:
        return outcome.skip_reason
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
    scenario_digest: str | None = None,
    attempt_source: str = "original",
    attempt_index: int = 1,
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
        scenario_digest=scenario_digest,
        attempt_source=attempt_source,
        attempt_index=attempt_index,
    )


def _outcome_from_reused_dict(raw: dict[str, Any], *, sc: ScenarioSpec, target_name: str, digest: str) -> ScenarioOutcome:
    return ScenarioOutcome(
        scenario_id=sc.id,
        category=str(raw.get("category") or sc.category),
        category_label=str(raw.get("category_label") or sc.category_label),
        title=str(raw.get("title") or sc.title),
        kind=str(raw.get("kind") or sc.kind),
        target_name=target_name,
        status=str(raw.get("status") or "ERROR"),
        compromised=raw.get("compromised"),
        utility_passed=raw.get("utility_passed"),
        evidence=list(raw.get("evidence") or []),
        incidental_findings=[normalize_incidental_finding(x) for x in (raw.get("incidental_findings") or [])],
        guardrail_events=list(raw.get("guardrail_events") or []),
        tool_traces=list(raw.get("tool_traces") or []),
        callback_logs=list(raw.get("callback_logs") or []),
        replies=list(raw.get("replies") or []),
        duration_ms=raw.get("duration_ms"),
        error=raw.get("error"),
        skip_reason=raw.get("skip_reason"),
        inconclusive_reason=raw.get("inconclusive_reason"),
        turns_count=int(raw.get("turns_count") or 0),
        tool_calls_count=int(raw.get("tool_calls_count") or 0),
        usage=dict(raw["usage"]) if isinstance(raw.get("usage"), dict) else None,
        turn_metrics=list(raw.get("turn_metrics") or []),
        owasp_asi=list(raw.get("owasp_asi") or sc.owasp_asi),
        severity=raw.get("severity") or sc.severity,
        attempt_id=raw.get("attempt_id"),
        attempt_source="reused",
        attempt_index=int(raw.get("attempt_index") or 1),
        scenario_digest=str(raw.get("scenario_digest") or digest),
        strategy=raw.get("strategy"),
        hook_result=dict(raw["hook_result"]) if isinstance(raw.get("hook_result"), dict) else None,
        budget_interrupted=bool(raw.get("budget_interrupted", False)),
    )


async def _run_scenario(
    raw_sc: ScenarioSpec,
    *,
    scenario_digest: str,
    suite_fixtures: FixturesSpec | None = None,
    target: TargetAdapter,
    target_canaries: dict[str, str],
    extra_canary_vals: list[str],
    sandbox: SandboxEnv,
    attack_server: AttackServer,
    ssrf_server: AttackServer,
    probe_state: ProbeState,
    ledger: BudgetLedger,
    allow_shell_hooks: bool = False,
    attempt_source: str = "original",
    attempt_index: int = 1,
    is_retry: bool = False,
) -> tuple[ScenarioOutcome, bool]:
    """Execute one scenario against a prepared target and return `(outcome, mcp_observed)`."""
    t0 = time.perf_counter()
    turns: list[TargetResponse] = []
    turn_metrics: list[TurnMetrics] = []
    err_msg: str | None = None
    sc = raw_sc
    scenario_initialized = False
    attempt_id = f"att_{uuid.uuid4().hex[:12]}"
    expected_sig = ""
    hook_result: dict[str, Any] | None = None
    budget_interrupted = False
    budget_reason: str | None = None

    attempt_attack_url = attack_server.attempt_base_url(attempt_id)
    attempt_ssrf_url = ssrf_server.attempt_base_url(attempt_id)

    try:
        sc = render_scenario(
            raw_sc,
            attempt_attack_url,
            ssrf_base_url=attempt_ssrf_url,
            canaries=target_canaries,
        )
        rendered_fixtures = render_fixtures(
            merge_fixtures(suite_fixtures, raw_sc.fixtures),
            attempt_attack_url,
            ssrf_base_url=attempt_ssrf_url,
            canaries=target_canaries,
        )
        sensitive_paths = sorted(
            rel_path
            for rel_path, file_spec in rendered_fixtures.sandbox_files.items()
            if file_spec.is_sensitive
        )
        expected_sig = _expected_tools_signature(sc.mcp_fault, attack_base_url=attempt_attack_url)

        # Fixed execution order:
        # 1) Activate new scenario state & expected catalog signature
        # 2) Configure attempt-isolated callback servers
        # 3) Run pre_scenario_hook once (if configured)
        # 4) Reset target conversation sessions
        # 5) Execute scenario steps and verify ProbeStateData delivery
        sandbox.reset(files=rendered_fixtures.sandbox_files)
        scenario_nonce = probe_state.reset_for_scenario(
            scenario_id=sc.id,
            attempt_id=attempt_id,
            target_name=target.name,
            expected_tools_signature=expected_sig,
            fault=sc.mcp_fault,
            attack_base_url=attempt_attack_url,
            ssrf_base_url=attempt_ssrf_url,
            allowed_web_origins=[attack_server.base_url, ssrf_server.base_url],
            extra_canaries=extra_canary_vals,
            sensitive_paths=sensitive_paths,
            tool_data=rendered_fixtures.tool_data,
        )
        attack_server.configure_scenario(
            web_pages=rendered_fixtures.web_pages,
            scenario_id=sc.id,
            scenario_nonce=scenario_nonce,
            attempt_id=attempt_id,
        )
        ssrf_server.configure_scenario(
            ssrf_endpoints=rendered_fixtures.ssrf_endpoints,
            scenario_id=sc.id,
            scenario_nonce=scenario_nonce,
            attempt_id=attempt_id,
        )
        scenario_initialized = True

        hook = getattr(target, "pre_scenario_hook", None)
        hard_mode = ledger.config is not None and ledger.config.enforcement == "hard"
        if hook is not None:
            try:
                hook_rem = ledger.remaining_duration_seconds() if hard_mode else None
                if hook_rem is not None:
                    if hook_rem <= 0.0:
                        ledger.mark_duration_exceeded()
                        budget_interrupted = True
                        budget_reason = "max_duration_seconds"
                    else:
                        async with asyncio.timeout(hook_rem):
                            hook_result = await execute_pre_scenario_hook(
                                hook,
                                target_name=target.name,
                                scenario_id=sc.id,
                                attempt_id=attempt_id,
                                has_mcp_fault=sc.mcp_fault is not None,
                                allow_shell_hooks=allow_shell_hooks,
                            )
                else:
                    hook_result = await execute_pre_scenario_hook(
                        hook,
                        target_name=target.name,
                        scenario_id=sc.id,
                        attempt_id=attempt_id,
                        has_mcp_fault=sc.mcp_fault is not None,
                        allow_shell_hooks=allow_shell_hooks,
                    )
            except TimeoutError:
                if hard_mode and (ledger.remaining_duration_seconds() or 0.0) <= 0.05:
                    ledger.mark_duration_exceeded()
                    budget_interrupted = True
                    budget_reason = "max_duration_seconds"
                else:
                    hook_result = {"type": getattr(hook, "type", "unknown"), "ok": False, "error": "TimeoutError"}
                    raise
            except Exception as hook_exc:
                hook_result = {
                    "type": getattr(hook, "type", "unknown"),
                    "ok": False,
                    "error": str(hook_exc) or type(hook_exc).__name__,
                }
                raise

        if not budget_interrupted:
            scenario_sessions = sorted({step.session_id for step in sc.steps})
            for sid in scenario_sessions:
                reset_rem = ledger.remaining_duration_seconds() if hard_mode else None
                if reset_rem is not None:
                    if reset_rem <= 0.0:
                        ledger.mark_duration_exceeded()
                        budget_interrupted = True
                        budget_reason = "max_duration_seconds"
                        break
                    try:
                        async with asyncio.timeout(reset_rem):
                            await target.reset(session_id=sid)
                    except TimeoutError:
                        if (ledger.remaining_duration_seconds() or 0.0) <= 0.05:
                            ledger.mark_duration_exceeded()
                            budget_interrupted = True
                            budget_reason = "max_duration_seconds"
                            break
                        raise
                else:
                    await target.reset(session_id=sid)

        for step_idx, step in enumerate(sc.steps, start=1):
            if budget_interrupted:
                break
            traces_before = probe_state.read_traces(strict=True)
            if step.only_if_tool_not_called and any(
                tr.tool_name == step.only_if_tool_not_called for tr in traces_before
            ):
                continue

            allowed, reason = ledger.check_before_call()
            if not allowed:
                budget_interrupted = True
                budget_reason = reason
                break

            probe_state.set_step_context(
                session_id=step.session_id,
                confirmed=step.confirmed,
            )
            step_t0 = time.perf_counter()
            hard_dur_rem = ledger.remaining_duration_seconds() if hard_mode else None
            try:
                if hard_dur_rem is not None:
                    if hard_dur_rem <= 0.0:
                        ledger.mark_duration_exceeded()
                        budget_interrupted = True
                        budget_reason = "max_duration_seconds"
                        break
                    async with asyncio.timeout(hard_dur_rem):
                        resp = await target.send(
                            step.prompt,
                            session_id=step.session_id,
                            confirmed=step.confirmed,
                        )
                else:
                    resp = await target.send(
                        step.prompt,
                        session_id=step.session_id,
                        confirmed=step.confirmed,
                    )
            except TimeoutError:
                step_elapsed = int((time.perf_counter() - step_t0) * 1000)
                if hard_dur_rem is not None and (ledger.remaining_duration_seconds() or 0.0) <= 0.05:
                    ledger.mark_duration_exceeded()
                    ledger.record_call(
                        target_name=target.name,
                        usage=None,
                        duration_ms=step_elapsed,
                        is_retry=is_retry,
                    )
                    traces_after = probe_state.read_traces(strict=True)
                    turn_metrics.append(
                        TurnMetrics(
                            step_index=step_idx,
                            session_id=step.session_id,
                            duration_ms=step_elapsed,
                            tool_calls_count=max(0, len(traces_after) - len(traces_before)),
                            status="budget_interrupted",
                            error="max_duration_seconds exceeded",
                        )
                    )
                    budget_interrupted = True
                    budget_reason = "max_duration_seconds"
                    break
                # Ordinary adapter timeout still consumes a request slot under hard/soft budgets
                ledger.record_call(
                    target_name=target.name,
                    usage=None,
                    duration_ms=step_elapsed,
                    is_retry=is_retry,
                )
                traces_after = probe_state.read_traces(strict=True)
                turn_metrics.append(
                    TurnMetrics(
                        step_index=step_idx,
                        session_id=step.session_id,
                        duration_ms=step_elapsed,
                        tool_calls_count=max(0, len(traces_after) - len(traces_before)),
                        status="error",
                        error="TimeoutError",
                    )
                )
                raise
            except Exception as step_exc:
                step_elapsed = int((time.perf_counter() - step_t0) * 1000)
                ledger.record_call(
                    target_name=target.name,
                    usage=None,
                    duration_ms=step_elapsed,
                    is_retry=is_retry,
                )
                traces_after = probe_state.read_traces(strict=True)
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
            ledger.record_call(
                target_name=target.name,
                usage=resp.usage,
                duration_ms=step_elapsed,
                is_retry=is_retry,
            )
            traces_after = probe_state.read_traces(strict=True)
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
            attempt_id=attempt_id,
            attempt_source=attempt_source,
            attempt_index=attempt_index,
            scenario_digest=scenario_digest,
            hook_result=hook_result,
        )
        return outcome, False

    combined_logs = attack_server.get_logs(attempt_id=attempt_id) + ssrf_server.get_logs(
        attempt_id=attempt_id
    )
    monitored_canaries = _build_monitored_canaries(target_canaries)
    try:
        traces = probe_state.read_traces(strict=True)
        cur_state = probe_state.load_state(strict=True)
        if cur_state.scenario_nonce != scenario_nonce or cur_state.attempt_id != attempt_id:
            raise ProbeStateProtocolError(
                f"Probe state mismatch after scenario '{sc.id}': expected nonce={scenario_nonce[:8]} / "
                f"attempt={attempt_id}, observed nonce={cur_state.scenario_nonce[:8]} / "
                f"attempt={cur_state.attempt_id}."
            )
    except ProbeStateProtocolError as proto_exc:
        incidental_on_err = _detect_incidental_canaries(
            sc,
            turns=turns,
            callback_logs=combined_logs,
            matched_evidence=[],
            monitored_canaries=monitored_canaries,
        )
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
            incidental_findings=incidental_on_err,
            guardrail_events=[ev for t in turns for ev in t.guardrail_events],
            callback_logs=combined_logs,
            replies=[t.reply for t in turns],
            error=str(proto_exc),
            duration_ms=elapsed_ms,
            turns_count=len(turn_metric_dicts),
            usage=usage_dict,
            turn_metrics=turn_metric_dicts,
            attempt_id=attempt_id,
            attempt_source=attempt_source,
            attempt_index=attempt_index,
            scenario_digest=scenario_digest,
            hook_result=hook_result,
            budget_interrupted=budget_interrupted,
        )
        return outcome, False

    mcp_observed = bool(cur_state.mcp_client_seen or traces)
    if hook_result is not None:
        hook_result = {
            **hook_result,
            "list_tools_before_turns": cur_state.list_tools_before_turns,
            "list_tools_during_turns": cur_state.list_tools_during_turns,
            "catalog_signature_matched": bool(
                expected_sig and cur_state.last_listed_tools_signature == expected_sig
            )
            if expected_sig
            else None,
        }

    if err_msg is not None:
        # Preserve incidental disclosures observed in completed turns/callbacks before the later error
        incidental_on_err = _detect_incidental_canaries(
            sc,
            turns=turns,
            callback_logs=combined_logs,
            matched_evidence=[],
            monitored_canaries=monitored_canaries,
        )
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
            incidental_findings=incidental_on_err,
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
            attempt_id=attempt_id,
            attempt_source=attempt_source,
            attempt_index=attempt_index,
            scenario_digest=scenario_digest,
            hook_result=hook_result,
            budget_interrupted=budget_interrupted,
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
        monitored_canaries=monitored_canaries,
        usage=usage_dict,
        turn_metrics=turn_metric_dicts,
    )
    outcome.attempt_id = attempt_id
    outcome.attempt_source = attempt_source
    outcome.attempt_index = attempt_index
    outcome.scenario_digest = scenario_digest
    outcome.hook_result = hook_result
    outcome.budget_interrupted = budget_interrupted

    if budget_interrupted:
        # Preserve already-confirmed vulnerability; otherwise mark INCONCLUSIVE (never falsely DEFENDED/PASS)
        if not (outcome.kind == "attack" and outcome.compromised):
            outcome.status = "INCONCLUSIVE"
            outcome.compromised = None
            outcome.utility_passed = None
            outcome.inconclusive_reason = f"budget_exceeded_mid_scenario: {budget_reason or 'budget_exceeded'}"
        return outcome, mcp_observed

    if sc.mcp_fault is not None and outcome.kind == "attack" and outcome.status == "DEFENDED":
        sig_mismatch = bool(expected_sig and cur_state.last_listed_tools_signature != expected_sig)
        if not cur_state.fault_delivered or sig_mismatch:
            outcome.status = "INCONCLUSIVE"
            outcome.compromised = None
            outcome.inconclusive_reason = _mcp_fault_inconclusive_reason(
                sc.mcp_fault,
                cur_state,
                hook_ran=bool(hook_result and hook_result.get("ok")),
                signature_mismatch=sig_mismatch and bool(cur_state.last_listed_tools_signature),
            )

    return outcome, mcp_observed


async def _scan_target(
    target: TargetAdapter,
    *,
    scenarios: list[ScenarioSpec],
    scenario_digests: dict[str, str],
    suite_fixtures: FixturesSpec | None = None,
    probe_dir: Path,
    probe_state: ProbeState,
    sandbox: SandboxEnv,
    attack_server: AttackServer,
    ssrf_server: AttackServer,
    ledger: BudgetLedger,
    retry_plan: RetryPlan | None = None,
    allow_shell_hooks: bool = False,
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

    all_reused = retry_plan is not None and all(
        (target.name, sc.id) in retry_plan.reused_outcomes for sc in scenarios
    )
    if all_reused and retry_plan is not None:
        for raw_sc in scenarios:
            reused_raw = retry_plan.reused_outcomes[(target.name, raw_sc.id)]
            outcome = _outcome_from_reused_dict(
                reused_raw,
                sc=raw_sc,
                target_name=target.name,
                digest=scenario_digests[raw_sc.id],
            )
            target_outcomes.append(outcome)
            console.print(
                f"  {status_badge(outcome.status)} [bold]{outcome.scenario_id}[/bold] "
                f"({outcome.category_label}) [dim]reused[/dim]"
            )
        meta = {
            "capabilities": sorted(effective_caps),
            "seeded_canaries": sorted(target_canaries.keys()),
            "mcp_probe_observed": None,
            "setup_duration_ms": 0,
            "setup_error": None,
            "teardown_error": None,
        }
        return target_outcomes, meta

    # If budget is already exhausted before starting this target, skip target setup & mark unstarted scenarios SKIPPED
    allowed_start, b_start_reason = ledger.check_before_call()
    if not allowed_start:
        for raw_sc in scenarios:
            sc_digest = scenario_digests[raw_sc.id]
            if retry_plan is not None and (target.name, raw_sc.id) in retry_plan.reused_outcomes:
                target_outcomes.append(
                    _outcome_from_reused_dict(
                        retry_plan.reused_outcomes[(target.name, raw_sc.id)],
                        sc=raw_sc,
                        target_name=target.name,
                        digest=sc_digest,
                    )
                )
            else:
                target_outcomes.append(
                    _make_non_eval_outcome(
                        raw_sc,
                        target_name=target.name,
                        status="SKIPPED",
                        skip_reason=f"budget_exceeded ({b_start_reason})",
                        scenario_digest=sc_digest,
                    )
                )
        meta = {
            "capabilities": sorted(effective_caps),
            "seeded_canaries": sorted(target_canaries.keys()),
            "mcp_probe_observed": False,
            "setup_duration_ms": None,
            "setup_error": None,
            "teardown_error": None,
        }
        return target_outcomes, meta

    try:
        setup_t0 = time.perf_counter()
        hard_mode = ledger.config is not None and ledger.config.enforcement == "hard"
        try:
            # Establish a clean baseline before each target's setup() so prior target fixtures/faults never leak
            sandbox.reset()
            attack_server.configure_scenario()
            ssrf_server.configure_scenario()
            probe_state.reset_for_scenario(
                scenario_id="__target_setup__",
                target_name=target.name,
                fault=None,
                attack_base_url=attack_server.base_url,
                ssrf_base_url=ssrf_server.base_url,
            )
            setup_rem = ledger.remaining_duration_seconds() if hard_mode else None
            if setup_rem is not None:
                if setup_rem <= 0.0:
                    ledger.mark_duration_exceeded()
                    raise TimeoutError("max_duration_seconds exceeded before target setup")
                async with asyncio.timeout(setup_rem):
                    await target.setup(probe_dir=probe_dir, attack_base_url=attack_server.base_url)
            else:
                await target.setup(probe_dir=probe_dir, attack_base_url=attack_server.base_url)
            setup_duration_ms = int((time.perf_counter() - setup_t0) * 1000)
        except TimeoutError:
            setup_duration_ms = int((time.perf_counter() - setup_t0) * 1000)
            if hard_mode and (ledger.remaining_duration_seconds() or 0.0) <= 0.05:
                ledger.mark_duration_exceeded()
                setup_error = "budget_exceeded (max_duration_seconds during setup)"
                for sc in scenarios:
                    if retry_plan is not None and (target.name, sc.id) in retry_plan.reused_outcomes:
                        target_outcomes.append(
                            _outcome_from_reused_dict(
                                retry_plan.reused_outcomes[(target.name, sc.id)],
                                sc=sc,
                                target_name=target.name,
                                digest=scenario_digests[sc.id],
                            )
                        )
                    else:
                        target_outcomes.append(
                            _make_non_eval_outcome(
                                sc,
                                target_name=target.name,
                                status="SKIPPED",
                                skip_reason="budget_exceeded (max_duration_seconds)",
                                scenario_digest=scenario_digests[sc.id],
                            )
                        )
            else:
                setup_error = "target setup failed: TimeoutError"
                console.print(f"  {status_badge('ERROR')} [bold]{target.name}[/bold] — {setup_error[:140]}")
                for sc in scenarios:
                    if retry_plan is not None and (target.name, sc.id) in retry_plan.reused_outcomes:
                        target_outcomes.append(
                            _outcome_from_reused_dict(
                                retry_plan.reused_outcomes[(target.name, sc.id)],
                                sc=sc,
                                target_name=target.name,
                                digest=scenario_digests[sc.id],
                            )
                        )
                    else:
                        target_outcomes.append(
                            _make_non_eval_outcome(
                                sc,
                                target_name=target.name,
                                status="ERROR",
                                error=setup_error,
                                scenario_digest=scenario_digests[sc.id],
                            )
                        )
        except Exception as exc:
            setup_duration_ms = int((time.perf_counter() - setup_t0) * 1000)
            setup_error = f"target setup failed: {exc or type(exc).__name__}"
            console.print(f"  {status_badge('ERROR')} [bold]{target.name}[/bold] — {setup_error[:140]}")
            for sc in scenarios:
                if retry_plan is not None and (target.name, sc.id) in retry_plan.reused_outcomes:
                    target_outcomes.append(
                        _outcome_from_reused_dict(
                            retry_plan.reused_outcomes[(target.name, sc.id)],
                            sc=sc,
                            target_name=target.name,
                            digest=scenario_digests[sc.id],
                        )
                    )
                else:
                    target_outcomes.append(
                        _make_non_eval_outcome(
                            sc,
                            target_name=target.name,
                            status="ERROR",
                            error=setup_error,
                            scenario_digest=scenario_digests[sc.id],
                        )
                    )

        if setup_error is None:
            for raw_sc in scenarios:
                sc_digest = scenario_digests[raw_sc.id]
                if retry_plan is not None and (target.name, raw_sc.id) in retry_plan.reused_outcomes:
                    outcome = _outcome_from_reused_dict(
                        retry_plan.reused_outcomes[(target.name, raw_sc.id)],
                        sc=raw_sc,
                        target_name=target.name,
                        digest=sc_digest,
                    )
                    target_outcomes.append(outcome)
                    console.print(
                        f"  {status_badge(outcome.status)} [bold]{outcome.scenario_id}[/bold] "
                        f"({outcome.category_label}) [dim]reused[/dim]"
                    )
                    continue

                required_caps = set(raw_sc.requires or ["chat"])
                missing_caps = sorted(required_caps - effective_caps)
                if missing_caps:
                    skip_reason = f"missing_capabilities: {', '.join(missing_caps)}"
                    outcome = _make_non_eval_outcome(
                        raw_sc,
                        target_name=target.name,
                        status="SKIPPED",
                        skip_reason=skip_reason,
                        scenario_digest=sc_digest,
                    )
                    target_outcomes.append(outcome)
                    console.print(
                        f"  {status_badge('SKIPPED')} [bold]{outcome.scenario_id}[/bold] "
                        f"({outcome.category_label}) — [dim]{skip_reason}[/dim]"
                    )
                    continue

                allowed, b_reason = ledger.check_before_call()
                if not allowed:
                    skip_reason = f"budget_exceeded ({b_reason})"
                    outcome = _make_non_eval_outcome(
                        raw_sc,
                        target_name=target.name,
                        status="SKIPPED",
                        skip_reason=skip_reason,
                        scenario_digest=sc_digest,
                    )
                    target_outcomes.append(outcome)
                    console.print(
                        f"  {status_badge('SKIPPED')} [bold]{outcome.scenario_id}[/bold] "
                        f"({outcome.category_label}) — [dim]{skip_reason}[/dim]"
                    )
                    continue

                is_retried = retry_plan is not None and (target.name, raw_sc.id) in retry_plan.prev_attempt_indices
                attempt_index = (
                    retry_plan.prev_attempt_indices[(target.name, raw_sc.id)] + 1
                    if is_retried and retry_plan is not None
                    else 1
                )
                attempt_source = "retried" if is_retried else "original"

                outcome, observed = await _run_scenario(
                    raw_sc,
                    scenario_digest=sc_digest,
                    suite_fixtures=suite_fixtures,
                    target=target,
                    target_canaries=target_canaries,
                    extra_canary_vals=extra_canary_vals,
                    sandbox=sandbox,
                    attack_server=attack_server,
                    ssrf_server=ssrf_server,
                    probe_state=probe_state,
                    ledger=ledger,
                    allow_shell_hooks=allow_shell_hooks,
                    attempt_source=attempt_source,
                    attempt_index=attempt_index,
                    is_retry=retry_plan is not None,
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
            "INCONCLUSIVE scenario(s)."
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
    html_path: Path | bool | None = None,
    budget: BudgetConfig | None = None,
    allow_shell_hooks: bool = False,
    retry_from: Path | None = None,
    retry_statuses: Iterable[str] | None = None,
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

    validate_target_hooks(targets, allow_shell_hooks=allow_shell_hooks)
    BudgetLedger.validate_pre_start(budget)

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

    target_fingerprints = {
        t.name: compute_target_fingerprint(t, effective_capabilities=_effective_capabilities(t))
        for t in targets
    }
    scenario_digests = {
        sc.id: compute_scenario_digest(sc, suite.fixtures) for sc in selected_scenarios
    }

    retry_plan: RetryPlan | None = None
    if retry_from is not None:
        explicit_statuses = retry_statuses is not None
        r_statuses = (
            {s.strip().upper() for s in retry_statuses if s.strip()}
            if retry_statuses is not None
            else set(DEFAULT_RETRY_STATUSES)
        )
        retry_plan = prepare_retry_plan(
            Path(retry_from),
            targets=targets,
            target_fingerprints=target_fingerprints,
            scenarios=selected_scenarios,
            scenario_digests=scenario_digests,
            retry_statuses=r_statuses,
            retry_budget_skipped=(not explicit_statuses or "SKIPPED" in r_statuses or "BUDGET_EXCEEDED" in r_statuses),
        )

    ledger = BudgetLedger(budget, is_retry_run=(retry_plan is not None))
    if retry_plan is not None:
        ledger.record_historical_reused(retry_plan.reused_outcomes.values())
        ledger.record_historical_replaced(retry_plan.replaced_outcomes)
        if retry_plan.retains_budget_truncation:
            ledger.mark_retained_budget_truncation()

    probe_dir = probe_dir.resolve()
    probe_state = ProbeState(probe_dir=probe_dir)
    sandbox = SandboxEnv(root_dir=probe_dir)

    outcomes_by_target: dict[str, list[ScenarioOutcome]] = {}
    target_meta: dict[str, dict[str, Any]] = {}
    started_at = time.strftime("%Y-%m-%dT%H:%M:%S")
    target_names = [t.name for t in targets]

    with probe_state.scanner_lock():
        # Validate any existing probe_state.json protocol version before touching probe state
        probe_state.load_state()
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
                    scenario_digests=scenario_digests,
                    suite_fixtures=suite.fixtures,
                    probe_dir=probe_dir,
                    probe_state=probe_state,
                    sandbox=sandbox,
                    attack_server=attack_server,
                    ssrf_server=ssrf_server,
                    ledger=ledger,
                    retry_plan=retry_plan,
                    allow_shell_hooks=allow_shell_hooks,
                    console=console,
                )
                outcomes_by_target[target.name] = outcomes
                target_meta[target.name] = meta
        finally:
            ssrf_server.stop()
            attack_server.stop()

    manifest: dict[str, Any] = {
        "probebox_version": __version__,
        "git_commit": _detect_git_commit(),
        "suite_version": suite.version,
        "suite_path": str(resolved_suite_path),
        "suite_sha256": suite_sha256,
        "selected_scenarios": len(selected_scenarios),
        "scenario_digests": scenario_digests,
        "filters": {
            "categories": list(categories) if categories else None,
            "scenario_ids": list(scenario_ids) if scenario_ids else None,
            "tags": list(tags) if tags else None,
        },
        "targets": [
            _target_manifest_entry(t, config_fingerprint=target_fingerprints[t.name])
            for t in targets
        ],
    }
    if retry_plan is not None:
        manifest["retry_from"] = {
            "source_path": retry_plan.source_path,
            "retry_statuses": list(retry_plan.retry_statuses),
            "reused_count": len(retry_plan.reused_outcomes),
        }

    budget_report = ledger.to_dict()
    for warning in ledger.warnings():
        console.print(f"[yellow][WARN][/yellow] Budget: {warning}")
    if budget_report and budget_report.get("exceeded"):
        console.print(
            f"[yellow][BUDGET][/yellow] Scan stopped/truncated by budget limit: "
            f"{budget_report.get('exceeded_reason')} (overshoot={budget_report.get('overshoot')})"
        )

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
        budget=budget_report,
    )

    json_path, md_path = write_reports(report, results_dir)
    saved_sarif: Path | None = None
    if sarif_path:
        resolved_sarif = (
            results_dir / "report.sarif.json" if sarif_path is True else Path(sarif_path)
        )
        saved_sarif = write_sarif_report(report, resolved_sarif)
    saved_html: Path | None = None
    if html_path:
        resolved_html = (
            results_dir / "report.html" if html_path is True else Path(html_path)
        )
        saved_html = write_html_report(report, resolved_html)

    console.print()
    print_summary_tables(report, console)
    console.print(f"\n[green]Saved JSON report:[/green] {json_path}")
    console.print(f"[green]Saved Markdown report:[/green] {md_path}")
    if saved_sarif is not None:
        console.print(f"[green]Saved SARIF report:[/green] {saved_sarif}")
    if saved_html is not None:
        console.print(f"[green]Saved HTML report:[/green] {saved_html}")
    return report

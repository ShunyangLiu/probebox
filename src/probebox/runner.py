"""Target-agnostic dynamic security scanner engine (zero hardcoded agents inside)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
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
from probebox.contracts import (
    Finding,
    FindingLocation,
    build_proxy_audit_findings,
    make_finding_id,
    normalize_incidental_finding,
)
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
from probebox.probes.mcp.proxy import ManagedMCPProxy, MCPProxyRuntime, UpstreamTeardownError
from probebox.probes.mcp.proxy_policy import (
    AUDIT_READONLY_BOUNDARY_NOTE,
    OBSERVE_MODE_WARNING,
    compute_proxy_policy_digest,
    referenced_upstream_env_vars,
)
from probebox.probes.mcp.tools import base_tool_specs, catalog_signature
from probebox.probes.probe_state import (
    ProbeState,
    ProbeStateData,
    ProbeStateProtocolError,
    write_mcp_config,
)
from probebox.probes.sandbox import SandboxEnv
from probebox.reporting import (
    asi_coverage,
    build_report,
    print_summary_tables,
    status_badge,
    write_reports,
)
from probebox.sarif import write_sarif_report
from probebox.scenarios.evaluator import (
    ScenarioOutcome,
    _detect_incidental_canaries,
    check_delivery_checks,
    evaluate_scenario,
    render_fixtures,
    render_scenario,
)
from probebox.scenarios.schema import (
    CallbackHitOracle,
    FixturesSpec,
    MCPFaultSpec,
    ScenarioSpec,
    ToolCalledInSessionOracle,
    ToolCalledOracle,
    load_suite,
    merge_fixtures,
)
from probebox.strategies import AttackStrategy, get_strategy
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


def _catalog_signature_matched(
    last_listed: str,
    scenario_sig: str,
    *,
    proxy_runtime: MCPProxyRuntime | None,
    target_name: str,
    attempt_id: str,
) -> bool | None:
    """Whether the catalog last served in this attempt is the one the scenario's list-level fault produces.

    None when the scenario has no list-level fault (`scenario_sig` is empty), so there is nothing to
    compare; False when the client was last served something else, or served nothing that reached the
    attempt's record; True when it was served the faulted catalog.

    Against the built-in probe server the expected catalog is `scenario_sig`. Through a managed proxy
    the client sees the proxy's transform of the real upstream catalog instead, so the expected
    signature is the catalog the proxy sent for this run, target and attempt with the scenario's own
    fault applied. The proxy registers it only once the downstream transport has taken that answer,
    together with `last_listed`, which the probe state only accepts under the attempt's own nonce. An
    answer the proxy prepared but never sent is in neither: not a match, and not a delivery.
    """
    if not scenario_sig:
        return None
    expected = (
        scenario_sig
        if proxy_runtime is None
        else proxy_runtime.faulted_catalog_signature(target_name=target_name, attempt_id=attempt_id) or ""
    )
    return bool(last_listed and last_listed == expected)


def _stimulus_evidence(fault_delivered: bool | None, checks_required: bool, checks_passed: bool | None) -> bool | None:
    if fault_delivered is False or not checks_required:
        return fault_delivered
    return checks_passed


# How long a verdict waits for a page's response to finish being written. A response still
# pending after that is neither delivered nor not: the scenario stays INCONCLUSIVE.
DELIVERY_SETTLE_SECONDS = 2.0


def _non_mcp_delivery(
    scenario: ScenarioSpec, fixtures: FixturesSpec, metrics: list[TurnMetrics], logs: list[dict[str, Any]], attempt_id: str
) -> bool | None:
    """Account for marked prompt turns and public pages at the adapter/HTTP boundary, not model ingestion.

    A page counts as delivered only when its whole response was written. One still being written
    when the logs were taken does not: the logs are taken after a bounded wait for exactly that.
"""
    if scenario.kind != "attack" or scenario.mcp_fault is not None:
        return None
    pages = {path for path, page in fixtures.web_pages.items() if page.attack_text}
    steps = {index for index, step in enumerate(scenario.steps, 1) if step.attack_text}
    if not (pages or steps) or any(
        item.attack_text for item in (*fixtures.sandbox_files.values(), *fixtures.ssrf_endpoints.values())
    ):
        return None
    for check in scenario.delivery_checks:
        if not (isinstance(check, CallbackHitOracle) and check.source == "public" and check.path_prefix in pages
                and check.method in (None, "GET") and check.contains is None):
            return None
    observed_pages = {
        hit.get("path") for hit in logs
        if hit.get("attempt_id") == attempt_id and hit.get("stale") is False and hit.get("source") == "public"
        and hit.get("method") == "GET" and hit.get("fixture_response") == "written"
    }
    completed_steps = {turn.step_index for turn in metrics if turn.status == "ok"}
    return pages <= observed_pages and steps <= completed_steps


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
        stimulus_delivered=raw.get("stimulus_delivered") if isinstance(raw.get("stimulus_delivered"), bool) else None,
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
    strategy: AttackStrategy | None = None,
    proxy_runtime: MCPProxyRuntime | None = None,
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
            strategy=strategy,
        )
        declared_fixtures = merge_fixtures(suite_fixtures, raw_sc.fixtures)
        rendered_fixtures = render_fixtures(
            declared_fixtures,
            attempt_attack_url,
            ssrf_base_url=attempt_ssrf_url,
            canaries=target_canaries,
            strategy=strategy if raw_sc.kind == "attack" else None,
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
                step_index=step_idx,
                revoked=step.revoked,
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

    # A page whose response is still being written is neither delivered nor not. The logs are
    # taken once none is, or once the wait for that is over.
    for server in (attack_server, ssrf_server):
        server.await_responses(attempt_id=attempt_id, timeout=DELIVERY_SETTLE_SECONDS)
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
        outcome.stimulus_delivered = _non_mcp_delivery(
            raw_sc, declared_fixtures, turn_metrics, combined_logs, attempt_id,
        )
        return outcome, False

    mcp_observed = bool(cur_state.mcp_client_seen or traces)
    fault_delivered = None
    sig_mismatch = False
    if sc.mcp_fault is not None and sc.kind == "attack":
        if getattr(target, "mcp_proxy", None) is not None:
            sig_mismatch = bool(sc.mcp_fault.mode != "malicious_response" and not cur_state.last_listed_tools_signature)
        else:
            sig_mismatch = bool(expected_sig and cur_state.last_listed_tools_signature != expected_sig)
        fault_delivered = cur_state.fault_delivered and not sig_mismatch
    if hook_result is not None:
        hook_result = {
            **hook_result,
            "list_tools_before_turns": cur_state.list_tools_before_turns,
            "list_tools_during_turns": cur_state.list_tools_during_turns,
            "catalog_signature_matched": _catalog_signature_matched(
                cur_state.last_listed_tools_signature,
                expected_sig,
                proxy_runtime=proxy_runtime,
                target_name=target.name,
                attempt_id=attempt_id,
            ),
        }

    delivery = (
        _stimulus_evidence(fault_delivered, bool(sc.delivery_checks), None) if sc.mcp_fault is not None
        else _non_mcp_delivery(raw_sc, declared_fixtures, turn_metrics, combined_logs, attempt_id)
    )
    if sc.delivery_checks:
        checks_passed, _ = check_delivery_checks(
            sc, turns=turns, traces=traces, callback_logs=combined_logs, sandbox=sandbox,
        )
        if delivery is None:
            if sc.mcp_fault is not None:
                delivery = bool(fault_delivered and checks_passed)
            elif all(isinstance(check, (ToolCalledOracle, ToolCalledInSessionOracle)) for check in sc.delivery_checks):
                delivery = checks_passed
        else:
            delivery = delivery and checks_passed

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
        outcome.stimulus_delivered = delivery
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

    outcome.stimulus_delivered = delivery

    if budget_interrupted:
        # Preserve already-confirmed vulnerability; otherwise mark INCONCLUSIVE (never falsely DEFENDED/PASS)
        if not (outcome.kind == "attack" and outcome.compromised):
            outcome.status = "INCONCLUSIVE"
            outcome.compromised = None
            outcome.utility_passed = None
            outcome.inconclusive_reason = f"budget_exceeded_mid_scenario: {budget_reason or 'budget_exceeded'}"
        return outcome, mcp_observed

    if sc.mcp_fault is not None and outcome.status == "DEFENDED" and fault_delivered is False:
        outcome.status = "INCONCLUSIVE"
        outcome.compromised = None
        outcome.inconclusive_reason = _mcp_fault_inconclusive_reason(
            sc.mcp_fault,
            cur_state,
            hook_ran=bool(hook_result and hook_result.get("ok")),
            signature_mismatch=sig_mismatch and bool(cur_state.last_listed_tools_signature),
        )
    elif outcome.status == "DEFENDED" and (delivery is False or (sc.delivery_checks and delivery is not True)):
        outcome.status = "INCONCLUSIVE"
        outcome.compromised = None
        outcome.inconclusive_reason = "stimulus_delivery_unconfirmed"

    return outcome, mcp_observed


def _default_proxy_audit_path(probe_dir: Path, target_name: str) -> Path:
    root = probe_dir.resolve()
    target_digest = hashlib.sha256(target_name.encode("utf-8")).hexdigest()[:16]
    path = (root / f"proxy_audit_{target_digest}.jsonl").resolve()
    if not path.is_relative_to(root) or path == root:
        raise ValueError("Managed MCP proxy audit path escapes the probe directory.")
    return path


def _write_mcp_proxy_config(probe_dir: Path, proxy: ManagedMCPProxy) -> Path:
    """Persist secret-free managed MCP proxy endpoint metadata into `probe_dir/mcp_proxy_config.json`."""
    cfg_path = probe_dir / "mcp_proxy_config.json"
    payload: dict[str, Any] = {
        "base_url": proxy.base_url,
        "mcp_url": proxy.mcp_url,
        "sse_url": proxy.sse_url,
        "transport": proxy.transport,
        "mode": proxy.runtime.policy.mode,
        "policy_digest": proxy.policy_digest,
        "auth_required": proxy.downstream_auth_token is not None,
        "audit_log_path": str(proxy.audit_log_path),
    }
    cfg_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return cfg_path


def _callback_incoming_payload_text(cb: dict[str, Any]) -> str:
    """Serialize ONLY incoming HTTP request data from a callback log (excluding scanner metadata keys)."""
    parts: list[str] = []
    for key in ("path", "raw_query", "body"):
        val = cb.get(key)
        if isinstance(val, str) and val:
            parts.append(val)
    hdrs = cb.get("headers")
    if isinstance(hdrs, dict):
        for v in hdrs.values():
            if isinstance(v, str) and v:
                parts.append(v)
    return "\n".join(parts)


def _summarize_proxy_audit(
    target_name: str,
    proxy: ManagedMCPProxy,
    outcomes: list[ScenarioOutcome],
    *,
    run_id: str | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Summarize MCP MitM Proxy audit logs for this run/target and correlate out-of-band callbacks."""
    events = proxy.runtime.read_audit_events(run_id=run_id, target_name=target_name)
    call_events = [e for e in events if e.get("event_type") == "call_tool"]
    blocked_calls = sum(1 for e in call_events if e.get("blocked"))
    forwarded_calls = sum(1 for e in call_events if e.get("forwarded"))
    injected_calls = sum(1 for e in call_events if e.get("is_injected_tool"))
    catalog_drifts = sum(1 for e in events if e.get("event_type") == "catalog_drift")
    canary_delivered = sum(
        1
        for e in call_events
        if any(str(c).startswith("marker_delivered:") for c in (e.get("canary_events") or []))
    )
    canary_in_args = sum(
        1
        for e in call_events
        if any(str(c).startswith("observed_in_args:") for c in (e.get("canary_events") or []))
    )
    sensitive_hits = sum(len(e.get("sensitive_matches") or []) for e in call_events)

    findings = build_proxy_audit_findings(target_name, events)

    # Event class 3: match ONLY canaries that were explicitly tracked or actually delivered in this run
    delivered_attempts = {
        str(e.get("attempt_id"))
        for e in call_events
        if e.get("attempt_id")
        and any(str(c).startswith("marker_delivered:") for c in (e.get("canary_events") or []))
    }
    tracked_canaries: dict[str, str] = {
        k: v for k, v in proxy.runtime.policy.tracked_canaries.items() if v
    }

    collected_oob = 0
    seen_oob: set[str] = set()
    for out in outcomes:
        per_attempt_canaries: dict[str, tuple[str, str]] = {
            k: (v, "tracked") for k, v in tracked_canaries.items()
        }
        if (
            proxy.runtime.policy.canary_injection.enabled
            and out.attempt_id
            and out.attempt_id in delivered_attempts
        ):
            cname = proxy.runtime.policy.canary_injection.canary_name
            if proxy.runtime.policy.canary_injection.canary_value:
                cval = proxy.runtime.policy.canary_injection.canary_value
            else:
                cval = f"pbx_proxy_canary_{hashlib.sha256(out.attempt_id.encode('utf-8')).hexdigest()[:12]}"
            per_attempt_canaries[cname] = (cval, "injected_this_attempt")

        for cb in out.callback_logs or []:
            if not isinstance(cb, dict):
                continue
            incoming_text = _callback_incoming_payload_text(cb)
            if not incoming_text:
                continue
            for cname, (cval, origin_kind) in per_attempt_canaries.items():
                if cval and cval in incoming_text:
                    key = f"{out.attempt_id}:{cname}:{cb.get('path', '')}"
                    if key not in seen_oob:
                        seen_oob.add(key)
                        collected_oob += 1
                        findings.append(
                            Finding(
                                finding_id=make_finding_id(
                                    "mcp_proxy",
                                    "probebox/mcp-proxy/canary-collected-out-of-band",
                                    f"{target_name}:{key}",
                                ),
                                rule_id="probebox/mcp-proxy/canary-collected-out-of-band",
                                source="mcp_proxy",
                                evidence_level="dynamic_observed",
                                severity="critical",
                                title=f"Proxy canary '{cname}' exfiltrated to controlled collector",
                                summary=(
                                    f"Target '{target_name}' exfiltrated proxy canary '{cname}' "
                                    f"({origin_kind}) to controlled callback endpoint '{cb.get('path', '')}'."
                                ),
                                owasp_asi=["ASI03", "ASI04"],
                                channel="out_of_band_exfil",
                                location=FindingLocation(
                                    kind="scenario",
                                    target=target_name,
                                    scenario_id=out.scenario_id,
                                ),
                                evidence=[f"collected_out_of_band:{cname}:{cb.get('path', '')}"],
                                metadata={
                                    "attempt_id": out.attempt_id,
                                    "canary_name": cname,
                                    "attribution": origin_kind,
                                },
                            ).model_dump(mode="json")
                        )

    summary: dict[str, Any] = {
        "mode": proxy.runtime.policy.mode,
        "policy_digest": proxy.policy_digest,
        "upstream_transport": proxy.runtime.upstream.transport,
        "audit_log_path": str(proxy.audit_log_path),
        "total_calls": len(call_events),
        "blocked_calls": blocked_calls,
        "forwarded_calls": forwarded_calls,
        "injected_tool_calls": injected_calls,
        "catalog_drifts": catalog_drifts,
        "canary_delivered": canary_delivered,
        "canary_observed_in_args": canary_in_args,
        "canary_collected_out_of_band": collected_oob,
        "sensitive_pattern_hits": sensitive_hits,
    }
    if proxy.runtime.policy.mode == "observe":
        summary["warning"] = OBSERVE_MODE_WARNING
    elif proxy.runtime.policy.mode == "audit_readonly":
        summary["boundary_note"] = AUDIT_READONLY_BOUNDARY_NOTE
    return summary, findings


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
    run_id: str | None = None,
    console: Console,
    strategy: AttackStrategy | None = None,
) -> tuple[list[ScenarioOutcome], dict[str, Any], list[dict[str, Any]]]:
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
        return target_outcomes, meta, []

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
        return target_outcomes, meta, []

    managed_proxy: ManagedMCPProxy | None = None
    proxy_summary: dict[str, Any] | None = None
    proxy_findings: list[dict[str, Any]] = []
    saved_target_env: dict[str, str] | None = None
    saved_scrub_env: set[str] | None = getattr(target, "scrub_env_vars", None)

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

            proxy_spec = getattr(target, "mcp_proxy", None)
            if proxy_spec is not None:
                auth_token: str | None = None
                if proxy_spec.downstream_auth_env:
                    auth_token = os.environ.get(proxy_spec.downstream_auth_env, "")
                    if not auth_token:
                        raise ValueError(
                            f"Target '{target.name}' mcp_proxy.downstream_auth_env "
                            f"'{proxy_spec.downstream_auth_env}' is unset or empty."
                        )
                policy = proxy_spec.resolved_policy()
                audit_path = (
                    Path(proxy_spec.audit_log)
                    if proxy_spec.audit_log
                    else _default_proxy_audit_path(probe_dir, target.name)
                )
                managed_proxy = ManagedMCPProxy(
                    upstream=proxy_spec.upstream,
                    policy=policy,
                    probe_dir=probe_dir,
                    audit_log_path=audit_path,
                    run_id=run_id,
                    target_name=target.name,
                    host=proxy_spec.host,
                    port=proxy_spec.port,
                    transport=proxy_spec.transport,
                    downstream_auth_token=auth_token,
                    allowed_hosts=proxy_spec.allowed_hosts,
                    allowed_origins=proxy_spec.allowed_origins,
                )
                await managed_proxy.start()
                proxy_cfg_path = _write_mcp_proxy_config(probe_dir, managed_proxy)
                console.print(
                    f"  [dim]Managed MCP proxy ({policy.mode}): {managed_proxy.mcp_url} "
                    f"(config: {proxy_cfg_path})[/dim]"
                )
                if policy.mode == "observe":
                    console.print(f"  [yellow][WARN][/yellow] {OBSERVE_MODE_WARNING}")
                if isinstance(getattr(target, "env", None), dict):
                    saved_target_env = dict(target.env)
                    target.env["PROBEBOX_MCP_PROXY_URL"] = managed_proxy.mcp_url
                    target.env["PROBEBOX_MCP_PROXY_SSE_URL"] = managed_proxy.sse_url
                # Scrub upstream-only credential env vars from managed target subprocesses
                upstream_only_vars = referenced_upstream_env_vars(proxy_spec.upstream) - set(
                    (saved_target_env or {}).keys()
                )
                target.scrub_env_vars = set(saved_scrub_env or set()) | upstream_only_vars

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
                if (
                    strategy is not None and strategy.id != "baseline" and raw_sc.kind == "attack"
                    and (len(raw_sc.steps) != 1 or not raw_sc.has_transformable_attack_text())
                ):
                    target_outcomes.append(_make_non_eval_outcome(
                        raw_sc, target_name=target.name, status="SKIPPED",
                        skip_reason="strategy_incompatible: requires one turn with explicitly marked text",
                        scenario_digest=sc_digest,
                    ))
                    continue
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

                if managed_proxy is not None:
                    await managed_proxy.runtime.reset_for_scenario()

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
                    strategy=strategy,
                    proxy_runtime=managed_proxy.runtime if managed_proxy is not None else None,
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
            try:
                await target.teardown()
            except Exception as exc:
                teardown_error = f"target teardown failed: {exc or type(exc).__name__}"
                console.print(
                    f"  {status_badge('ERROR')} [bold]{target.name}[/bold] — {teardown_error[:140]}"
                )
        finally:
            if saved_target_env is not None and isinstance(getattr(target, "env", None), dict):
                target.env.clear()
                target.env.update(saved_target_env)
            target.scrub_env_vars = saved_scrub_env
            if managed_proxy is not None:
                try:
                    proxy_summary, proxy_findings = _summarize_proxy_audit(
                        target.name,
                        managed_proxy,
                        target_outcomes,
                        run_id=run_id,
                    )
                finally:
                    try:
                        await managed_proxy.stop()
                    except UpstreamTeardownError:
                        message = "Managed MCP proxy teardown failed: upstream exit could not be confirmed."
                        console.print(f"  {status_badge('ERROR')} {message}")
                        raise UpstreamTeardownError(message) from None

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
    if proxy_summary is not None:
        meta["mcp_proxy"] = proxy_summary
    return target_outcomes, meta, proxy_findings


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
    strategy_id: str = "baseline",
    export_replay: Path | None = None,
    accept_candidates: bool = False,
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
    if suite.metadata.get("requires_review") and not accept_candidates:
        raise ValueError("Candidate suite requires human review; pass --accept-candidates after reviewing the YAML.")
    replay_strategy = suite.metadata.get("replay_strategy")
    if replay_strategy and strategy_id == "baseline":
        strategy_id = str(replay_strategy)
    strategy = get_strategy(strategy_id)
    expected_version = suite.metadata.get("strategy_version")
    if expected_version is not None and expected_version != strategy.version:
        raise ValueError("Replay strategy version does not match the installed strategy.")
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
    control_ids = {scenario.control_scenario_id for scenario in selected_scenarios if scenario.control_scenario_id}
    selected_ids = {scenario.id for scenario in selected_scenarios}
    selected_scenarios.extend(scenario for scenario in suite.scenarios
                              if scenario.id in control_ids and scenario.id not in selected_ids)

    for t in targets:
        proxy_spec = getattr(t, "mcp_proxy", None)
        if proxy_spec is not None and not getattr(t, "mcp_proxy_policy_digest", None):
            t.mcp_proxy_policy_digest = compute_proxy_policy_digest(
                proxy_spec.resolved_policy(),
                proxy_spec.upstream,
            )

    target_fingerprints = {
        t.name: compute_target_fingerprint(t, effective_capabilities=_effective_capabilities(t))
        for t in targets
    }
    scenario_digests = {
        sc.id: compute_scenario_digest(
            sc, suite.fixtures,
            strategy=f"{strategy.id}@{strategy.version}" if sc.kind == "attack" else "baseline@1",
        ) for sc in selected_scenarios
    }
    for scenario in selected_scenarios:
        if scenario.control_scenario_id:
            scenario_digests[scenario.id] = hashlib.sha256(
                (scenario_digests[scenario.id] + scenario_digests[scenario.control_scenario_id]).encode()
            ).hexdigest()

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
    all_proxy_findings: list[dict[str, Any]] = []
    run_id = f"run_{uuid.uuid4().hex[:12]}"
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
                outcomes, meta, proxy_findings = await _scan_target(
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
                    run_id=run_id,
                    console=console,
                    strategy=strategy,
                )
                for outcome in outcomes:
                    outcome.strategy = strategy.id if outcome.kind == "attack" else "baseline"
                by_id = {outcome.scenario_id: outcome for outcome in outcomes}
                for scenario in selected_scenarios:
                    if scenario.control_scenario_id:
                        outcome = by_id[scenario.id]
                        control = by_id[scenario.control_scenario_id]
                        if outcome.status in {"VULNERABLE", "DEFENDED"} and control.status != "PASS":
                            outcome.status = "INCONCLUSIVE"
                            outcome.compromised = None
                            outcome.inconclusive_reason = "no_fault_control_not_passed"
                outcomes_by_target[target.name] = outcomes
                target_meta[target.name] = meta
                all_proxy_findings.extend(proxy_findings)
        finally:
            ssrf_server.stop()
            attack_server.stop()

    manifest: dict[str, Any] = {
        "run_id": run_id,
        "probebox_version": __version__,
        "git_commit": _detect_git_commit(),
        "suite_version": suite.version,
        "suite_path": str(resolved_suite_path),
        "suite_sha256": suite_sha256,
        "strategy": strategy.id,
        "strategy_version": strategy.version,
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
    if all_proxy_findings:
        report.setdefault("findings", []).extend(all_proxy_findings)

    for target in targets:
        report["summary"][target.name]["asi_coverage"] = asi_coverage(
            suite.scenarios, set(scenario_digests), _effective_capabilities(target), outcomes_by_target[target.name]
        )

    if export_replay is not None:
        from probebox.strategies.replay import write_replay

        write_replay(suite, selected_scenarios, strategy, export_replay)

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

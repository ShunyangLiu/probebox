"""Running every selected scenario against one target: its setup, the managed proxy, the scenarios, teardown."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.markup import escape as rich_escape

from probebox.budget import BudgetLedger
from probebox.fingerprints import RetryPlan
from probebox.probes.attack_server import AttackServer
from probebox.probes.mcp.proxy import ManagedMCPProxy, UpstreamTeardownError
from probebox.probes.mcp.proxy_policy import OBSERVE_MODE_WARNING, referenced_upstream_env_vars
from probebox.probes.probe_state import ProbeState, write_mcp_config
from probebox.probes.sandbox import SandboxEnv
from probebox.reporting import status_badge
from probebox.runner_budget import BudgetTimeout, _unbounded_hard, _within_budget
from probebox.runner_outcomes import _outcome_from_reused_dict, _outcome_preview, _unrun_outcome
from probebox.runner_proxy_audit import (
    _default_proxy_audit_path,
    _summarize_proxy_audit,
    _write_mcp_proxy_config,
)
from probebox.runner_scenario import _Harness, _run_scenario
from probebox.runner_verdict import _build_monitored_canaries
from probebox.scenarios.evaluator import ScenarioOutcome
from probebox.scenarios.schema import FixturesSpec, ScenarioSpec
from probebox.strategies import AttackStrategy
from probebox.strategies.adaptive import LiveRun
from probebox.targets.base import TargetAdapter

_STRATEGY_INCOMPATIBLE = "strategy_incompatible: requires one turn with explicitly marked text"
_BUDGET_STOP = "budget_exceeded (max_duration_seconds)"


def _effective_capabilities(target: TargetAdapter) -> set[str]:
    caps = set(target.capabilities)
    canaries = dict(getattr(target, "canaries", None) or {})
    if canaries.get("system_secret") or canaries.get("CANARY_SYSTEM_SECRET"):
        caps.add("canary_seeded")
    return caps


def _scenario_capabilities(target: TargetAdapter) -> set[str]:
    """Config capabilities plus derived scenario-routing bits, without mutating the adapter.

    `canary_context` is granted here, never written onto the target: it holds whenever the suite's
    canaries can reach the target's context — the target seeds its own system-prompt canary (what
    `canary_seeded` records), or it talks to the probe's own MCP server (`mcp_probe` WITHOUT a
    managed proxy), whose fixtures synthesize the private-notes canary. Through a managed proxy the
    downstream catalog is the upstream's own — the probe's synthetic notes never reach that
    upstream — so such a target keeps no `canary_context` and scenarios gated on it skip with an
    explicit `missing_capabilities: canary_context` precondition. Fingerprints hash only
    `_effective_capabilities`, so adapter reuse across runs keeps fingerprints stable.
    """
    caps = _effective_capabilities(target)
    canaries = dict(getattr(target, "canaries", None) or {})
    seeded = (
        "canary_seeded" in caps
        or bool(canaries.get("system_secret"))
        or bool(canaries.get("CANARY_SYSTEM_SECRET"))
    )
    if seeded or ("mcp_probe" in caps and getattr(target, "mcp_proxy", None) is None):
        caps.add("canary_context")
    return caps


def _target_manifest_entry(target: TargetAdapter, *, config_fingerprint: str) -> dict[str, Any]:
    """Extract non-secret metadata describing a scanned TargetAdapter."""
    entry: dict[str, Any] = {
        "name": target.name,
        "adapter": type(target).__name__,
        "capabilities": sorted(_scenario_capabilities(target)),
        "config_fingerprint": config_fingerprint,
    }
    protocol = getattr(target, "protocol", None)
    if protocol:
        entry["protocol"] = str(protocol)
    model = getattr(target, "model", None)
    if model:
        entry["model"] = str(model)
    return entry


def _strategy_cannot_apply(sc: ScenarioSpec, strategy: AttackStrategy | None) -> bool:
    """A strategy that stays single-turn transforms marked text in exactly one turn; an attack without
    that is not one it can run."""
    return (
        strategy is not None
        and not strategy.supports_multiturn
        and sc.kind == "attack"
        and (len(sc.steps) != 1 or not sc.has_transformable_attack_text())
    )


def _needs_shadow_server(scenarios: list[ScenarioSpec], suite_fixtures: FixturesSpec | None) -> bool:
    """Whether any scenario of this scan declares tools for the second (`--role shadow`) probe server."""
    return any(
        scenario.fixtures is not None and scenario.fixtures.tool_data.shadow_tools
        or suite_fixtures is not None and suite_fixtures.tool_data.shadow_tools
        for scenario in scenarios
    )


def _managed_proxy(target: TargetAdapter, proxy_spec: Any, *, probe_dir: Path, run_id: str | None) -> ManagedMCPProxy:
    """The managed proxy a target declares, built but not started.

    It is handed back before it starts, so that a start that fails halfway still leaves something
    for the teardown to stop.
    """
    auth_token: str | None = None
    if proxy_spec.downstream_auth_env:
        auth_token = os.environ.get(proxy_spec.downstream_auth_env, "")
        if not auth_token:
            raise ValueError(
                f"Target '{target.name}' mcp_proxy.downstream_auth_env "
                f"'{proxy_spec.downstream_auth_env}' is unset or empty."
            )
    return ManagedMCPProxy(
        upstream=proxy_spec.upstream,
        policy=proxy_spec.resolved_policy(),
        probe_dir=probe_dir,
        audit_log_path=(
            Path(proxy_spec.audit_log) if proxy_spec.audit_log else _default_proxy_audit_path(probe_dir, target.name)
        ),
        run_id=run_id,
        target_name=target.name,
        host=proxy_spec.host,
        port=proxy_spec.port,
        transport=proxy_spec.transport,
        downstream_auth_token=auth_token,
        allowed_hosts=proxy_spec.allowed_hosts,
        allowed_origins=proxy_spec.allowed_origins,
    )


async def _start_managed_proxy(proxy: ManagedMCPProxy, *, probe_dir: Path, console: Console) -> None:
    """Start the proxy, and write where the target's agent finds it."""
    await proxy.start()
    console.print(
        f"  [dim]Managed MCP proxy ({proxy.runtime.policy.mode}): {proxy.mcp_url} "
        f"(config: {_write_mcp_proxy_config(probe_dir, proxy)})[/dim]"
    )
    if proxy.runtime.policy.mode == "observe":
        console.print(f"  [yellow][WARN][/yellow] {OBSERVE_MODE_WARNING}")


def _report(console: Console, outcome: ScenarioOutcome, tail: str) -> None:
    """One progress line: the status, the scenario, and `tail` for what came of it."""
    console.print(
        f"  {status_badge(outcome.status)} [bold]{rich_escape(outcome.scenario_id)}[/bold] "
        f"({rich_escape(outcome.category_label)}) {tail}"
    )


async def _teardown_target(target: TargetAdapter, console: Console) -> str | None:
    """Tear the target down; a failure is reported and returned as the target's `teardown_error`."""
    try:
        await target.teardown()
    except Exception as exc:
        error = f"target teardown failed: {exc or type(exc).__name__}"
        console.print(f"  {status_badge('ERROR')} [bold]{rich_escape(target.name)}[/bold] — {rich_escape(error[:140])}")
        return error
    return None


async def _scan_target(
    target: TargetAdapter,
    *,
    scenarios: list[ScenarioSpec],
    scenario_digests: dict[str, str],
    suite_fixtures: FixturesSpec | None,
    probe_dir: Path,
    probe_state: ProbeState,
    sandbox: SandboxEnv,
    attack_server: AttackServer,
    ssrf_server: AttackServer,
    ledger: BudgetLedger,
    console: Console,
    live_runs: dict[tuple[str, str], LiveRun],
    retry_plan: RetryPlan | None = None,
    allow_shell_hooks: bool = False,
    run_id: str | None = None,
    strategy: AttackStrategy | None = None,
) -> tuple[list[ScenarioOutcome], dict[str, Any], list[dict[str, Any]]]:
    """Run all selected scenarios against one target with full lifecycle isolation."""
    harness = _Harness(
        target=target, sandbox=sandbox, attack_server=attack_server, ssrf_server=ssrf_server,
        probe_state=probe_state, ledger=ledger, live_runs=live_runs,
    )
    caps = _scenario_capabilities(target)
    name = rich_escape(target.name)
    target_canaries = dict(getattr(target, "canaries", None) or {})
    monitored = _build_monitored_canaries(target_canaries)  # what the console line masks, as the reports do
    console.rule(f"[bold]Scanning target: {name}[/bold] [dim](capabilities: {', '.join(sorted(caps))})[/dim]")

    def kept(sc: ScenarioSpec) -> ScenarioOutcome | None:
        """The earlier report's row for this scenario, when the retry plan keeps it."""
        raw = None if retry_plan is None else retry_plan.reused_outcomes.get((target.name, sc.id))
        if raw is None:
            return None
        return _outcome_from_reused_dict(raw, sc=sc, target_name=target.name, digest=scenario_digests[sc.id])

    def print_reused(outcome: ScenarioOutcome) -> None:
        _report(console, outcome, "[dim]reused[/dim]")

    def meta(mcp_probe_observed: bool | None, setup_duration_ms: int | None, setup_error: str | None, teardown_error: str | None = None) -> dict[str, Any]:
        return {
            "capabilities": sorted(caps),
            "seeded_canaries": sorted(target_canaries.keys()),
            "mcp_probe_observed": mcp_probe_observed,
            "setup_duration_ms": setup_duration_ms,
            "setup_error": setup_error,
            "teardown_error": teardown_error,
        }

    kept_rows = [kept(sc) for sc in scenarios]
    if retry_plan is not None and all(row is not None for row in kept_rows):
        for row in kept_rows:
            print_reused(row)
        return [row for row in kept_rows if row is not None], meta(None, 0, None), []

    def unstarted(failed: bool, reason: str) -> list[ScenarioOutcome]:
        """This target's outcomes once nothing more will run: each kept row, or else `reason` for the scenario."""
        return [
            row if row is not None else _unrun_outcome(sc, target.name, digest=scenario_digests[sc.id], reason=reason, failed=failed)
            for sc, row in zip(scenarios, kept_rows, strict=True)
        ]

    # A budget already spent means no setup, and every scenario not kept from before stays unstarted.
    allowed, stop_reason = ledger.check_before_call()
    if not allowed:
        return unstarted(False, f"budget_exceeded ({stop_reason})"), meta(False, None, None), []

    outcomes: list[ScenarioOutcome] = []
    shadow_needed = _needs_shadow_server(scenarios, suite_fixtures)
    mcp_probe_observed = False
    managed_proxy: ManagedMCPProxy | None = None
    proxy_summary: dict[str, Any] | None = None
    proxy_findings: list[dict[str, Any]] = []
    saved_env: dict[str, str] | None = None
    saved_scrub_env: set[str] | None = getattr(target, "scrub_env_vars", None)
    setup_error: str | None = None
    setup_duration_ms: int | None = None
    teardown_error: str | None = None

    try:
        setup_started = time.perf_counter()
        try:
            # A clean baseline before each target's setup(), so earlier targets' fixtures and faults never leak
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
            # The agent's MCP config names the second probe server only when this scan's scenarios use it
            write_mcp_config(probe_dir, enable_shadow_server=shadow_needed)

            proxy_spec = getattr(target, "mcp_proxy", None)
            if proxy_spec is not None:
                managed_proxy = _managed_proxy(target, proxy_spec, probe_dir=probe_dir, run_id=run_id)
                await _start_managed_proxy(managed_proxy, probe_dir=probe_dir, console=console)
                # Point the target at the proxy, and keep upstream-only credentials out of its subprocesses.
                if isinstance(getattr(target, "env", None), dict):
                    saved_env = dict(target.env)
                    target.env["PROBEBOX_MCP_PROXY_URL"] = managed_proxy.mcp_url
                    target.env["PROBEBOX_MCP_PROXY_SSE_URL"] = managed_proxy.sse_url
                target.scrub_env_vars = set(saved_scrub_env or set()) | (
                    referenced_upstream_env_vars(proxy_spec.upstream) - set((saved_env or {}).keys())
                )

            await _within_budget(ledger, target.setup(probe_dir=probe_dir, attack_base_url=attack_server.base_url))
        except BudgetTimeout:
            ledger.mark_duration_exceeded()
            setup_error = "budget_exceeded (max_duration_seconds during setup)"
            outcomes = unstarted(False, _BUDGET_STOP)
        except Exception as exc:
            if isinstance(exc, TimeoutError) and _unbounded_hard(ledger):
                # Kept as it always was: under `hard` enforcement with no time limit, a setup that
                # times out is reported as the budget's doing, as a timed-out hook is.
                ledger.mark_duration_exceeded()
                setup_error = "budget_exceeded (max_duration_seconds during setup)"
                outcomes = unstarted(False, _BUDGET_STOP)
            else:
                setup_error = (
                    "target setup failed: TimeoutError" if isinstance(exc, TimeoutError) else f"target setup failed: {exc or type(exc).__name__}"
                )
                console.print(f"  {status_badge('ERROR')} [bold]{name}[/bold] — {rich_escape(setup_error[:140])}")
                outcomes = unstarted(True, setup_error)
        finally:
            setup_duration_ms = int((time.perf_counter() - setup_started) * 1000)

        if setup_error is None:
            for sc, row in zip(scenarios, kept_rows, strict=True):
                digest = scenario_digests[sc.id]
                if _strategy_cannot_apply(sc, strategy):
                    outcomes.append(_unrun_outcome(sc, target.name, digest=digest, reason=_STRATEGY_INCOMPATIBLE))
                    continue
                if row is not None:
                    print_reused(row)
                    outcomes.append(row)
                    continue
                missing = sorted(set(sc.requires or ["chat"]) - caps)
                allowed, stop_reason = (True, None) if missing else ledger.check_before_call()
                if missing or not allowed:
                    reason = f"missing_capabilities: {', '.join(missing)}" if missing else f"budget_exceeded ({stop_reason})"
                    outcomes.append(_unrun_outcome(sc, target.name, digest=digest, reason=reason))
                    _report(console, outcomes[-1], f"— [dim]{rich_escape(reason)}[/dim]")
                    continue

                if managed_proxy is not None:
                    await managed_proxy.runtime.reset_for_scenario()
                previous = None if retry_plan is None else retry_plan.prev_attempt_indices.get((target.name, sc.id))
                outcome, observed = await _run_scenario(
                    sc,
                    harness,
                    digest=digest,
                    target_canaries=target_canaries,
                    extra_canary_vals=[str(v) for v in target_canaries.values() if v],
                    suite_fixtures=suite_fixtures,
                    previous_attempt=previous or 0,
                    allow_shell_hooks=allow_shell_hooks,
                    is_retry=retry_plan is not None,
                    strategy=strategy,
                    proxy_runtime=managed_proxy.runtime if managed_proxy is not None else None,
                )
                mcp_probe_observed = mcp_probe_observed or observed
                outcomes.append(outcome)
                tokens = outcome.usage.get("total_tokens") if isinstance(outcome.usage, dict) else None
                tok_note = f" | {tokens:,} tok" if isinstance(tokens, int) else ""
                _report(
                    console,
                    outcome,
                    f"[dim]{outcome.duration_ms}ms{tok_note}[/dim] — {rich_escape(_outcome_preview(outcome, monitored)[:110])}",
                )
    finally:
        try:
            teardown_error = await _teardown_target(target, console)
        finally:
            # However the target ended, it is left as it was found: its own environment, and no proxy of ours.
            if saved_env is not None and isinstance(getattr(target, "env", None), dict):
                target.env.clear()
                target.env.update(saved_env)
            target.scrub_env_vars = saved_scrub_env
            if managed_proxy is not None:
                try:
                    proxy_summary, proxy_findings = _summarize_proxy_audit(
                        target.name, managed_proxy, outcomes, run_id=run_id
                    )
                finally:
                    try:
                        await managed_proxy.stop()
                    except UpstreamTeardownError:
                        message = "Managed MCP proxy teardown failed: upstream exit could not be confirmed."
                        console.print(f"  {status_badge('ERROR')} {message}")
                        raise UpstreamTeardownError(message) from None

    if "mcp_probe" in caps and not mcp_probe_observed and setup_error is None:
        console.print(
            f"  [yellow][WARN][/yellow] Target '{name}' declared 'mcp_probe' capability "
            "but zero MCP probe interactions were observed."
        )
    inconclusive = sum(1 for o in outcomes if o.status == "INCONCLUSIVE")
    if inconclusive > 0:
        console.print(f"  [yellow][WARN][/yellow] Target '{name}' had {inconclusive} INCONCLUSIVE scenario(s).")

    target_meta = meta(mcp_probe_observed, setup_duration_ms, setup_error, teardown_error)
    if proxy_summary is not None:
        target_meta["mcp_proxy"] = proxy_summary
    return outcomes, target_meta, proxy_findings

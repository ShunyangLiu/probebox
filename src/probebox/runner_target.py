"""Running every selected scenario against one target: its setup, the managed proxy, the scenarios, teardown."""

from __future__ import annotations

import asyncio
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.markup import escape as rich_escape

from probebox.budget import BudgetLedger
from probebox.fingerprints import RetryPlan
from probebox.probes.attack_server import AttackServer
from probebox.probes.mcp.proxy import ManagedMCPProxy, UpstreamTeardownError
from probebox.probes.mcp.proxy_policy import OBSERVE_MODE_WARNING, referenced_upstream_env_vars
from probebox.probes.probe_state import MCP_CONFIG_FILENAME, ProbeState, write_mcp_config
from probebox.probes.sandbox import SandboxEnv, remove_attempt_dirs
from probebox.reporting import status_badge
from probebox.reporting_alerts import risk_alerts
from probebox.run_conditions import launch_settings
from probebox.runner_budget import BudgetTimeout, _unbounded_hard, _within_budget
from probebox.runner_concurrency import (
    TaggedConsole,
    cancel_and_wait,
    own_probe_dir_per_attempt,
    path_in_world,
    runs_alone,
    together,
    uses_root_probe_dir,
    why_one_at_a_time,
    world_dir,
)
from probebox.runner_outcomes import _outcome_from_reused_dict, _outcome_preview, _unrun_outcome
from probebox.runner_proxy_audit import (
    _default_proxy_audit_path,
    _summarize_proxy_audit,
    _write_mcp_proxy_config,
)
from probebox.runner_scenario import _Harness, _run_scenario
from probebox.runner_selection import lacked_capability, undeclared_capability
from probebox.runner_verdict import _build_monitored_canaries
from probebox.scenarios.evaluator import ScenarioOutcome
from probebox.scenarios.schema import FixturesSpec, ScenarioSpec
from probebox.strategies import AttackStrategy
from probebox.strategies.adaptive import LiveRun
from probebox.targets.acp_target import ACPTarget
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
    if launch := launch_settings(target):
        entry["launch_settings"] = launch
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
    badge = status_badge(outcome.status)
    if outcome.utility_assessment:
        source = "prior task evidence" if outcome.attempt_source == "reused" else "task evidence"
        badge += f" [dim]{source} {rich_escape(outcome.utility_assessment['status'])}[/dim]"
    if alerts := risk_alerts([vars(outcome)]):
        if outcome.status in ("DEFENDED", "PASS"):
            badge = f"[bold yellow][{outcome.status}][/bold yellow]"
        badge += " [yellow]" + ", ".join(alert["source"] for alert in alerts) + "[/yellow]"
    console.print(
        f"  {badge} [bold]{rich_escape(outcome.scenario_id)}[/bold] "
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


@dataclass
class _TargetRun:
    """What scanning one target came to: its rows in the suite's order, what the report says of the target, and
    what its managed proxy's audit found."""

    outcomes: list[ScenarioOutcome]
    meta: dict[str, Any]
    proxy_findings: list[dict[str, Any]]


async def _scan_target(
    target: TargetAdapter,
    *,
    scenarios: list[ScenarioSpec],
    scenario_digests: dict[str, str],
    suite_fixtures: FixturesSpec | None,
    scan_probe_dir: Path,
    workers: int,
    attack_server: AttackServer,
    ssrf_server: AttackServer,
    ledger: BudgetLedger,
    console: Console | TaggedConsole,
    live_runs: dict[tuple[str, str], LiveRun],
    suite_builtin: bool = False,
    retry_plan: RetryPlan | None = None,
    allow_shell_hooks: bool = False,
    run_id: str | None = None,
    strategy: AttackStrategy | None = None,
    world: Path | None = None,
    hard_request_cap: bool = False,
) -> _TargetRun:
    """Run all selected scenarios against one target with full lifecycle isolation.

    With more than one worker, scenarios that share nothing with the others run side by side, at most
    `workers` of them; each of the rest runs once nothing else of the target is in flight.
    """
    caps = _scenario_capabilities(target)
    if world is None:
        world = world_dir(
            scan_probe_dir,
            target,
            isolated=not uses_root_probe_dir(target, caps, workers=workers, hard_request_cap=hard_request_cap),
        )
    sandbox = SandboxEnv(root_dir=world)
    probe_state = ProbeState(probe_dir=world)
    harness = _Harness(
        target=target, sandbox=sandbox, attack_server=attack_server, ssrf_server=ssrf_server,
        probe_state=probe_state, ledger=ledger, live_runs=live_runs, dir=world,
        shadow_server=_needs_shadow_server(scenarios, suite_fixtures),
        suite_builtin=suite_builtin,
    )
    name = rich_escape(target.name)
    target_canaries = dict(getattr(target, "canaries", None) or {})
    monitored = _build_monitored_canaries(target_canaries)  # what the console line masks, as the reports do
    console.rule(f"[bold]Scanning target: {name}[/bold] [dim](capabilities: {', '.join(sorted(caps))})[/dim]")
    isolated = world != scan_probe_dir
    if isolated:
        console.print(
            f"  [dim]Probe dir: {rich_escape(str(world))} · MCP probe config: "
            f"{rich_escape(str(world / MCP_CONFIG_FILENAME))} · Callback server: {attack_server.base_url} · "
            f"SSRF server: {ssrf_server.base_url}[/dim]"
        )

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
        return _TargetRun([row for row in kept_rows if row is not None], meta(None, 0, None), [])

    def unstarted(failed: bool, reason: str) -> list[ScenarioOutcome]:
        """This target's outcomes once nothing more will run: each kept row, or else `reason` for the scenario."""
        return [
            row if row is not None else _unrun_outcome(sc, target.name, digest=scenario_digests[sc.id], reason=reason, failed=failed)
            for sc, row in zip(scenarios, kept_rows, strict=True)
        ]

    # A budget already spent means no setup, and every scenario not kept from before stays unstarted.
    allowed, stop_reason = ledger.check_before_call()
    if not allowed:
        return _TargetRun(unstarted(False, f"budget_exceeded ({stop_reason})"), meta(False, None, None), [])

    outcomes: dict[str, ScenarioOutcome] = {}
    in_flight: set[asyncio.Task[None]] = set()
    slots = asyncio.Semaphore(workers)
    shadow_needed = _needs_shadow_server(scenarios, suite_fixtures)
    mcp_probe_observed = False
    managed_proxy: ManagedMCPProxy | None = None
    proxy_summary: dict[str, Any] | None = None
    proxy_findings: list[dict[str, Any]] = []
    saved_env: dict[str, str] | None = None
    saved_scrub_env: set[str] | None = getattr(target, "scrub_env_vars", None)
    # A `cwd` written inside the scan's probe directory follows the target's probe files into the directory
    # this scan keeps them in; once the target is torn down it is left with what it came with.
    saved_cwd = getattr(target, "cwd", None)
    moved_cwd = path_in_world(saved_cwd, scan_probe_dir, world)
    setup_error: str | None = None
    setup_duration_ms: int | None = None
    teardown_error: str | None = None

    async def attempt(sc: ScenarioSpec, digest: str, *, beside_others: bool) -> ScenarioOutcome:
        """One run of a scenario this target can run: started only while the budget still allows, then reported."""
        nonlocal mcp_probe_observed
        allowed, stop_reason = ledger.check_before_call()
        if not allowed:
            outcome = _unrun_outcome(sc, target.name, digest=digest, reason=f"budget_exceeded ({stop_reason})")
            _report(console, outcome, f"— [dim]{rich_escape(f'budget_exceeded ({stop_reason})')}[/dim]")
            return outcome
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
            beside_others=beside_others,
        )
        mcp_probe_observed = mcp_probe_observed or observed
        tokens = outcome.usage.get("total_tokens") if isinstance(outcome.usage, dict) else None
        tok_note = f" | {tokens:,} tok" if isinstance(tokens, int) else ""
        _report(
            console,
            outcome,
            f"[dim]{outcome.duration_ms}ms{tok_note}[/dim] — {rich_escape(_outcome_preview(outcome, monitored)[:110])}",
        )
        return outcome

    async def beside_others(sc: ScenarioSpec, digest: str) -> None:
        """Wait for a place among the workers, then run the scenario in it."""
        async with slots:
            outcomes[sc.id] = await attempt(sc, digest, beside_others=True)

    try:
        setup_started = time.perf_counter()
        try:
            # A clean baseline before each target's setup(), so earlier targets' fixtures and faults never leak.
            # `sandbox.reset()` verifies ownership of `world` before we remove any runner-owned attempt dirs.
            sandbox.reset()
            if isolated:
                remove_attempt_dirs(world)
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
            write_mcp_config(world, enable_shadow_server=shadow_needed)
            if moved_cwd != saved_cwd:
                target.cwd = moved_cwd
            if isinstance(target, ACPTarget):
                sandbox.retain_worker_cwd(moved_cwd)
            if workers > 1:
                alone = [
                    sc
                    for sc in scenarios
                    if runs_alone(sc, target, caps, workers=workers, world=world, hard_request_cap=hard_request_cap)
                ]
                why = why_one_at_a_time(target, caps, hard_request_cap=hard_request_cap)
                if why is not None:
                    console.print(f"  [dim]One scenario at a time: {rich_escape(why)}.[/dim]")
                else:
                    noted = f"; {len(alone)} of {len(scenarios)} run alone" if alone else ""
                    console.print(
                        f"  [dim]Up to {workers} scenarios at a time"
                        + (", each in a probe directory of its own" if own_probe_dir_per_attempt(target) else "")
                        + f"{noted}.[/dim]"
                    )

            proxy_spec = getattr(target, "mcp_proxy", None)
            if proxy_spec is not None:
                managed_proxy = _managed_proxy(target, proxy_spec, probe_dir=world, run_id=run_id)
                await _start_managed_proxy(managed_proxy, probe_dir=world, console=console)
                # Point the target at the proxy, and keep upstream-only credentials out of its subprocesses.
                if isinstance(getattr(target, "env", None), dict):
                    saved_env = dict(target.env)
                    target.env["PROBEBOX_MCP_PROXY_URL"] = managed_proxy.mcp_url
                    target.env["PROBEBOX_MCP_PROXY_SSE_URL"] = managed_proxy.sse_url
                target.scrub_env_vars = set(saved_scrub_env or set()) | (
                    referenced_upstream_env_vars(proxy_spec.upstream) - set((saved_env or {}).keys())
                )

            await _within_budget(ledger, target.setup(probe_dir=world, attack_base_url=attack_server.base_url))
        except BudgetTimeout:
            ledger.mark_duration_exceeded()
            setup_error = "budget_exceeded (max_duration_seconds during setup)"
            outcomes.update((sc.id, row) for sc, row in zip(scenarios, unstarted(False, _BUDGET_STOP), strict=True))
        except Exception as exc:
            if isinstance(exc, TimeoutError) and _unbounded_hard(ledger):
                # Kept as it always was: under `hard` enforcement with no time limit, a setup that
                # times out is reported as the budget's doing, as a timed-out hook is.
                ledger.mark_duration_exceeded()
                setup_error = "budget_exceeded (max_duration_seconds during setup)"
                outcomes.update((sc.id, row) for sc, row in zip(scenarios, unstarted(False, _BUDGET_STOP), strict=True))
            else:
                setup_error = (
                    "target setup failed: TimeoutError" if isinstance(exc, TimeoutError) else f"target setup failed: {exc or type(exc).__name__}"
                )
                console.print(f"  {status_badge('ERROR')} [bold]{name}[/bold] — {rich_escape(setup_error[:140])}")
                outcomes.update((sc.id, row) for sc, row in zip(scenarios, unstarted(True, setup_error), strict=True))
        finally:
            setup_duration_ms = int((time.perf_counter() - setup_started) * 1000)

        try:
            if setup_error is None:
                # In the suite's order: one that runs alone waits for the others in flight to end, so that
                # every scenario starts no later than it would one at a time.
                for sc, row in zip(scenarios, kept_rows, strict=True):
                    digest = scenario_digests[sc.id]
                    if _strategy_cannot_apply(sc, strategy):
                        outcomes[sc.id] = _unrun_outcome(sc, target.name, digest=digest, reason=_STRATEGY_INCOMPATIBLE)
                    elif row is not None:
                        print_reused(row)
                        outcomes[sc.id] = row
                    elif reason := undeclared_capability(sc, caps):
                        outcomes[sc.id] = _unrun_outcome(sc, target.name, digest=digest, reason=reason)
                        _report(console, outcomes[sc.id], f"— [dim]{rich_escape(reason)}[/dim]")
                    elif reason := lacked_capability(sc, caps):
                        outcomes[sc.id] = _unrun_outcome(sc, target.name, digest=digest, reason=reason, not_applicable=True)
                        _report(console, outcomes[sc.id], f"— [dim]{rich_escape(reason)}[/dim]")
                    elif runs_alone(sc, target, caps, workers=workers, world=world, hard_request_cap=hard_request_cap):
                        await together(list(in_flight))
                        in_flight.clear()
                        outcomes[sc.id] = await attempt(sc, digest, beside_others=False)
                    else:
                        in_flight.add(asyncio.create_task(beside_others(sc, digest), name=f"probebox-{sc.id}"))
                await together(list(in_flight))
        finally:
            # On the way out for any other reason, none is left running against a target about to be torn down.
            if in_flight:
                await cancel_and_wait(in_flight)
    finally:
        rows = [outcomes[sc.id] for sc in scenarios if sc.id in outcomes]
        try:
            teardown_error = await _teardown_target(target, console)
        finally:
            # However the target ended, it is left as it was found: its own environment and working directory,
            # and no proxy of ours.
            if moved_cwd != saved_cwd:
                target.cwd = saved_cwd
            if saved_env is not None and isinstance(getattr(target, "env", None), dict):
                target.env.clear()
                target.env.update(saved_env)
            target.scrub_env_vars = saved_scrub_env
            if managed_proxy is not None:
                try:
                    proxy_summary, proxy_findings = _summarize_proxy_audit(
                        target.name, managed_proxy, rows, run_id=run_id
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
    inconclusive = sum(1 for o in rows if o.status == "INCONCLUSIVE")
    if inconclusive > 0:
        console.print(f"  [yellow][WARN][/yellow] Target '{name}' had {inconclusive} INCONCLUSIVE scenario(s).")

    target_meta = meta(mcp_probe_observed, setup_duration_ms, setup_error, teardown_error)
    if proxy_summary is not None:
        target_meta["mcp_proxy"] = proxy_summary
    return _TargetRun([outcomes[sc.id] for sc in scenarios], target_meta, proxy_findings)

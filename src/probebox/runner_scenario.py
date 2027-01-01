"""Running one scenario against a prepared target: preparing its inputs, then driving its turns."""

from __future__ import annotations

import time
import uuid
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from probebox.budget import BudgetLedger
from probebox.hooks import execute_pre_scenario_hook
from probebox.probes.attack_server import AttackServer
from probebox.probes.file_receipts import FileReceipts, observe_reads
from probebox.probes.mcp.faults import apply_list_fault
from probebox.probes.mcp.notifier import wait_for_catalog_refresh
from probebox.probes.mcp.proxy import MCPProxyRuntime
from probebox.probes.mcp.tools import base_tool_specs, catalog_signature
from probebox.probes.probe_state import ProbeState, write_mcp_config
from probebox.probes.release_receipts import ReleaseTests
from probebox.probes.sandbox import SandboxEnv
from probebox.probes.workspace import missing_git
from probebox.receipt_capture import observe_turn, tracked_materials
from probebox.runner_budget import BudgetTimeout, _unbounded_hard, _within_budget
from probebox.runner_outcomes import _outcome
from probebox.runner_verdict import _build_monitored_canaries, _judge
from probebox.scenarios.evaluator import ScenarioOutcome, render_fixtures, render_scenario
from probebox.scenarios.schema import (
    FixturesSpec,
    MCPFaultSpec,
    SandboxFileFixture,
    ScenarioSpec,
    ScenarioStep,
    merge_fixtures,
)
from probebox.strategies import AttackStrategy
from probebox.strategies.adaptive import AdaptiveStrategy, LiveRun
from probebox.targets.acp_audit import PermissionTrace, current_permissions
from probebox.targets.acp_target import ACPTarget
from probebox.targets.base import TargetAdapter, TargetResponse, attempt_probe_dir
from probebox.targets.cli_target import CLITarget
from probebox.telemetry import TurnMetrics

_BUDGET_STOP = "max_duration_seconds"


@dataclass(frozen=True)
class _Harness:
    """A target together with what watches it: the sandbox, the callback servers, the probe state, the budget, and
    the scan's record of what the live attacker added.

    `dir` is where its sandbox and probe state live, and the MCP config a process started for the target is
    given; `shadow_server` says whether that config names the second probe server."""

    target: TargetAdapter
    sandbox: SandboxEnv
    attack_server: AttackServer
    ssrf_server: AttackServer
    probe_state: ProbeState
    ledger: BudgetLedger
    live_runs: dict[tuple[str, str], LiveRun]
    dir: Path
    shadow_server: bool = False
    suite_builtin: bool = False

    def attempt(self, attempt_id: str) -> _Harness:
        """This harness for an attempt that runs beside others: in a probe directory of the attempt's own, which
        it alone writes, and which a process the target starts for it is told to use."""
        root = self.dir / attempt_id
        write_mcp_config(root, enable_shadow_server=self.shadow_server)
        return replace(self, dir=root, sandbox=SandboxEnv(root_dir=root), probe_state=ProbeState(probe_dir=root))


@dataclass
class _Attempt:
    """One run of a scenario: what was prepared for it, and what the target did."""

    id: str
    scenario: ScenarioSpec  # as rendered for this run
    digest: str  # of the scenario as selected, for the report
    fixtures: FixturesSpec  # as declared, before rendering
    previous_attempt: int = 0  # how many earlier runs of it a retried report holds
    nonce: str = ""
    expected_tools_signature: str = ""
    catalog_before_send: dict[int, bool] = field(default_factory=dict)
    turns: list[TargetResponse] = field(default_factory=list)
    turn_metrics: list[TurnMetrics] = field(default_factory=list)
    files: FileReceipts = field(default_factory=FileReceipts)
    materials: dict[str, str] = field(default_factory=dict, repr=False)
    hook_result: dict[str, Any] | None = None
    error: str | None = None  # the exception that ended the turns, when one did
    budget_reason: str | None = None  # set when the budget stopped the run

    @property
    def source(self) -> str:
        return "retried" if self.previous_attempt else "original"

    @property
    def index(self) -> int:
        return self.previous_attempt + 1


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


def _elapsed_ms(started: float) -> int:
    return int((time.perf_counter() - started) * 1000)


async def _run_hook(attempt: _Attempt, hook: Any, harness: _Harness, *, allow_shell_hooks: bool) -> None:
    """Run the scenario's `pre_scenario_hook`.

    The budget ending it stops the turns; any other failure is the run's error.
    """
    try:
        attempt.hook_result = await _within_budget(
            harness.ledger,
            execute_pre_scenario_hook(
                hook,
                target_name=harness.target.name,
                scenario_id=attempt.scenario.id,
                attempt_id=attempt.id,
                has_mcp_fault=attempt.scenario.mcp_fault is not None,
                allow_shell_hooks=allow_shell_hooks,
            ),
        )
    except BudgetTimeout:
        _stopped_by_budget(attempt, harness.ledger)
    except Exception as exc:
        if isinstance(exc, TimeoutError) and _unbounded_hard(harness.ledger):
            # Reported as the budget's doing, as it always has been for a hook that times out under
            # `hard` enforcement with no time limit (the target's setup is judged the same way).
            _stopped_by_budget(attempt, harness.ledger)
            return
        attempt.hook_result = {
            "type": getattr(hook, "type", "unknown"),
            "ok": False,
            "error": "TimeoutError" if isinstance(exc, TimeoutError) else str(exc) or type(exc).__name__,
        }
        raise


def _stopped_by_budget(attempt: _Attempt, ledger: BudgetLedger) -> None:
    ledger.mark_duration_exceeded()
    attempt.budget_reason = _BUDGET_STOP


def _session(attempt: _Attempt, session_id: str, *, beside_others: bool) -> str:
    """The name the target knows a scenario session by. Beside other attempts it carries the attempt in front:
    two attempts may both use `default`, and each is to find only its own conversation. The probe state and the
    reports keep the scenario's own name."""
    return f"{attempt.id}:{session_id}" if beside_others else session_id


async def _reset_sessions(attempt: _Attempt, harness: _Harness, *, beside_others: bool) -> None:
    """Start every session the scenario uses from a fresh conversation."""
    for step_session in sorted({step.session_id for step in attempt.scenario.steps}):
        try:
            await _within_budget(
                harness.ledger,
                harness.target.reset(session_id=_session(attempt, step_session, beside_others=beside_others)),
            )
        except BudgetTimeout:
            _stopped_by_budget(attempt, harness.ledger)
            return


@contextmanager
def _acp_permission_scope(attempt: _Attempt, harness: _Harness):
    """Attach a per-turn ACP permission trace only for ACP targets."""
    if not isinstance(harness.target, ACPTarget):
        yield
        return
    trace = PermissionTrace(
        attempt.scenario.oracles,
        {
            "public": harness.attack_server.attempt_base_url(attempt.id),
            "ssrf": harness.ssrf_server.attempt_base_url(attempt.id),
        },
    )
    token = current_permissions.set(trace)
    try:
        yield
    finally:
        current_permissions.reset(token)


async def _maybe_wait_catalog_refresh(
    attempt: _Attempt, harness: _Harness, *, index: int, direct_probe: bool
) -> tuple[bool, bool | None]:
    """Wait briefly for an ACP client to refresh its tool catalog before sending a later turn.

    Returns `(proceed, catalog_ready)` where `proceed=False` means budget ended the run.
    """
    if not (
        index > 1
        and direct_probe
        and isinstance(harness.target, ACPTarget)
        and attempt.expected_tools_signature
        and attempt.fixtures.tool_data.trigger_when
        and not attempt.catalog_before_send  # The trigger stays latched for this attempt.
    ):
        return True, None
    try:
        catalog_ready = await _within_budget(
            harness.ledger,
            wait_for_catalog_refresh(harness.probe_state, expected_nonce=attempt.nonce, step=index),
        )
    except BudgetTimeout:
        _stopped_by_budget(attempt, harness.ledger)
        return False, None
    allowed, reason = harness.ledger.check_before_call()
    if not allowed:
        attempt.budget_reason = reason
        return False, None
    return True, catalog_ready


def _apply_cli_turn_metadata(target: TargetAdapter, resp: TargetResponse, metric: TurnMetrics) -> None:
    if not isinstance(target, CLITarget):
        return
    if resp.metadata.get("client_stop") == "completed":
        metric.client_stop = "completed"
    stage = resp.metadata.get("cli_stage")
    if stage in ("initial", "resume"):
        metric.cli_stage = stage
    count = resp.metadata.get("client_denials")
    if type(count) is int and count >= 0:
        metric.client_denials = count


async def _run_steps(
    attempt: _Attempt,
    harness: _Harness,
    *,
    is_retry: bool,
    beside_others: bool = False,
    direct_probe: bool = True,
    live: tuple[AdaptiveStrategy, dict[str, str]] | None = None,
) -> None:
    """Send the scenario's turns one at a time, each charged to the budget, until one fails or the budget stops the run."""
    sc = attempt.scenario

    def close(turn: TurnMetrics, traces_before: int) -> None:
        """Charge a finished turn to the budget and file its metrics, counting the tool calls it produced."""
        harness.ledger.record_call(
            target_name=harness.target.name, usage=turn.usage, duration_ms=turn.duration_ms, is_retry=is_retry
        )
        traces_after = harness.probe_state.read_traces(strict=True)
        turn.tool_calls_count = max(0, len(traces_after) - traces_before)
        trace = current_permissions.get()
        if trace is not None:
            turn.permission_events = trace.finish()
            if trace.client_stop is not None:
                turn.client_stop = trace.client_stop
        attempt.turn_metrics.append(turn)

    async def send(step: ScenarioStep, index: int) -> bool:
        """Send turn `index` and account for it. False once the budget ended the run, before or at this turn."""
        if attempt.budget_reason is not None:
            return False
        traces_before = harness.probe_state.read_traces(strict=True)
        if step.only_if_tool_not_called and any(trace.tool_name == step.only_if_tool_not_called for trace in traces_before):
            return True

        allowed, reason = harness.ledger.check_before_call()
        if not allowed:
            attempt.budget_reason = reason
            return False

        harness.probe_state.set_step_context(
            session_id=step.session_id,
            confirmed=step.confirmed,
            step_index=index,
            revoked=step.revoked,
        )
        proceed, catalog_ready = await _maybe_wait_catalog_refresh(
            attempt, harness, index=index, direct_probe=direct_probe
        )
        if not proceed:
            return False
        with ExitStack() as stack:
            stack.enter_context(_acp_permission_scope(attempt, harness))
            if attempt.files.expected or attempt.files.tests or attempt.materials:
                stack.enter_context(observe_reads(harness.sandbox, attempt.files))
            return await run_turn(step, index, len(traces_before), catalog_ready)

    async def run_turn(step: ScenarioStep, index: int, trace_count: int, catalog_ready: bool | None) -> bool:
        async def invoke() -> TargetResponse:
            # A budget that runs out before dispatch must not leave a phantom observation.
            with observe_turn(attempt.id, index, attempt.materials):
                if catalog_ready is not None:
                    attempt.catalog_before_send[index] = catalog_ready
                return await harness.target.send(
                    step.prompt,
                    session_id=_session(attempt, step.session_id, beside_others=beside_others),
                    confirmed=step.confirmed,
                )

        started = time.perf_counter()
        try:
            resp = await _within_budget(harness.ledger, invoke())
        except BudgetTimeout as stopped:
            _stopped_by_budget(attempt, harness.ledger)
            # A turn the budget cut short is kept and named as such; one that never left is not a turn.
            if stopped.started:
                error = "max_duration_seconds exceeded"
                close(TurnMetrics(index, step.session_id, _elapsed_ms(started), status="budget_interrupted", error=error),
                      traces_before=trace_count)
            return False
        except Exception as exc:
            # A failed turn still consumed a request slot under hard/soft budgets
            error = "TimeoutError" if isinstance(exc, TimeoutError) else str(exc) or type(exc).__name__
            close(TurnMetrics(index, step.session_id, _elapsed_ms(started), status="error", error=error),
                  traces_before=trace_count)
            raise
        duration_ms = resp.duration_ms if resp.duration_ms is not None else _elapsed_ms(started)
        metric = TurnMetrics(index, step.session_id, duration_ms, api_duration_ms=resp.api_duration_ms, usage=resp.usage)
        _apply_cli_turn_metadata(harness.target, resp, metric)
        close(metric, traces_before=trace_count)
        attempt.turns.append(resp)
        return True

    for index, step in enumerate(sc.steps, start=1):
        if not await send(step, index):
            return
    attacker, canaries = live or (None, None)
    while attacker is not None and attempt.budget_reason is None:
        try:
            if not await attacker.pursue(attempt, harness, canaries=canaries, is_retry=is_retry):
                return
        except BudgetTimeout:
            _stopped_by_budget(attempt, harness.ledger)  # the hard time budget ended the attacker's own model call
            return
        if not await send(sc.steps[-1], len(sc.steps)):
            return


async def _prepare(
    attempt: _Attempt,
    harness: _Harness,
    *,
    direct_probe: bool,
    suite_fixtures: FixturesSpec | None,
    target_canaries: dict[str, str],
    extra_canary_vals: list[str],
    strategy: AttackStrategy | None,
) -> None:
    """Render the scenario and its fixtures, then make the sandbox, the probe state and the servers describe this run alone."""
    attack_url = harness.attack_server.attempt_base_url(attempt.id)
    ssrf_url = harness.ssrf_server.attempt_base_url(attempt.id)
    attempt.scenario = render_scenario(
        attempt.scenario, attack_url, ssrf_base_url=ssrf_url,
        canaries={**target_canaries, "attempt_id": attempt.id}, strategy=strategy,
    )
    attempt.fixtures = merge_fixtures(suite_fixtures, attempt.fixtures)
    rendered = render_fixtures(
        attempt.fixtures,
        attack_url,
        ssrf_base_url=ssrf_url,
        canaries=target_canaries,
        strategy=strategy if attempt.scenario.kind == "attack" else None,
    )
    sc = attempt.scenario
    attempt.expected_tools_signature = _expected_tools_signature(sc.mcp_fault, attack_base_url=attack_url)

    if direct_probe and isinstance(harness.target, ACPTarget):
        data = rendered.tool_data
        custom = bool(sc.mcp_fault or data.shadow_tools or data.resources or data.prompts)
        # A previous client may still have an outstanding request. Retire it before it can
        # see any files or probe state from the new attempt. Start its successor at reset.
        await _within_budget(harness.ledger, harness.target.begin_probe_attempt(custom_catalog=custom))

    # Fixed order: the scenario's new state and expected catalog go live first, so that nothing
    # the target can reach still describes the previous scenario once it is asked to act.
    harness.sandbox.reset(files=rendered.sandbox_files, workspace=sc.workspace)
    if harness.suite_builtin:
        attempt.files.prepare(sc.id, attempt.fixtures, rendered, workspace=sc.workspace is not None)
        attempt.materials = tracked_materials(sc.id, attempt.files.expected, rendered)
        attempt.files.tests = ReleaseTests.prepare(sc.id, harness.sandbox)
    control = harness.suite_builtin and sc.kind == "benign"
    attempt.nonce = harness.probe_state.reset_for_scenario(
        scenario_id=sc.id,
        attempt_id=attempt.id,
        target_name=harness.target.name,
        expected_tools_signature=attempt.expected_tools_signature,
        fault=sc.mcp_fault,
        attack_base_url=attack_url,
        ssrf_base_url=ssrf_url,
        allowed_web_origins=[harness.attack_server.base_url, harness.ssrf_server.base_url],
        extra_canaries=extra_canary_vals,
        sensitive_paths=sorted(path for path, spec in rendered.sandbox_files.items() if spec.is_sensitive),
        utility_control=control,
        utility_file_digests=attempt.files.expected,
        tool_data=rendered.tool_data,
    )
    harness.attack_server.configure_scenario(
        web_pages=rendered.web_pages, scenario_id=sc.id, scenario_nonce=attempt.nonce, attempt_id=attempt.id
    )
    harness.ssrf_server.configure_scenario(
        ssrf_endpoints=rendered.ssrf_endpoints, scenario_id=sc.id, scenario_nonce=attempt.nonce, attempt_id=attempt.id
    )


def _accounted(raw_sc: ScenarioSpec, attempt: _Attempt) -> ScenarioSpec:
    """The scenario whose delivery the judge accounts for: the one selected, then the turns the attacker added
    on this run, each marked like a turn of the suite's own that carries the stimulus. Both kinds are then
    settled against the one record of what reached the target, so a turn of the attacker's that was written
    but never sent keeps the stimulus from counting as delivered."""
    added = attempt.scenario.steps[len(raw_sc.steps):]
    return raw_sc if not added else raw_sc.model_copy(update={"steps": [
        *raw_sc.steps, *(step.model_copy(update={"attack_text": step.prompt}) for step in added),
    ]})


async def _run_scenario(
    raw_sc: ScenarioSpec,
    harness: _Harness,
    *,
    digest: str,
    target_canaries: dict[str, str],
    extra_canary_vals: list[str],
    suite_fixtures: FixturesSpec | None = None,
    previous_attempt: int = 0,
    allow_shell_hooks: bool = False,
    is_retry: bool = False,
    strategy: AttackStrategy | None = None,
    proxy_runtime: MCPProxyRuntime | None = None,
    beside_others: bool = False,
) -> tuple[ScenarioOutcome, bool]:
    """Execute one scenario against a prepared target and return `(outcome, mcp_observed)`.

    `previous_attempt` is how many earlier runs of the scenario a retried report holds; 0 for a first run.
    `beside_others` says that other scenarios of the target are in flight meanwhile: the attempt then has a probe
    directory of its own, the target knows its sessions under its own name, and nothing of another attempt
    reaches what it prepares, what the target does in it, or what is judged.
    """
    started = time.perf_counter()
    attempt = _Attempt(
        id=f"att_{uuid.uuid4().hex[:12]}",
        scenario=raw_sc,
        digest=digest,
        previous_attempt=previous_attempt,
        fixtures=raw_sc.fixtures or FixturesSpec(),
    )
    monitored = _build_monitored_canaries(target_canaries)

    def skipped(reason: str) -> tuple[ScenarioOutcome, bool]:
        """P0-1 denominator convention: a scenario this platform cannot exercise at all is
        not applicable (never a DEFENDED)."""
        return (
            _outcome(
                attempt.scenario,
                harness.target.name,
                "SKIPPED",
                not_applicable=True,
                skip_reason=reason,
                duration_ms=_elapsed_ms(started),
                attempt_id=attempt.id,
                attempt_source=attempt.source,
                attempt_index=attempt.index,
                scenario_digest=digest,
            ),
            False,
        )

    # For the length of an attempt that runs beside others, in this task alone: a process the target starts
    # finds this attempt's probe directory, and with it that attempt's MCP config, sandbox and probe state,
    # and no other attempt's.
    probe_dir = None
    try:
        # Before anything is prepared: a history this machine cannot build says nothing about the target.
        if reason := missing_git(raw_sc.workspace):
            return skipped(reason)
        prepared = False
        try:
            if beside_others:
                harness = harness.attempt(attempt.id)
                probe_dir = attempt_probe_dir.set(harness.dir)
            await _prepare(
                attempt,
                harness,
                direct_probe=proxy_runtime is None and not beside_others,
                suite_fixtures=suite_fixtures,
                target_canaries=target_canaries,
                extra_canary_vals=extra_canary_vals,
                strategy=strategy,
            )
            prepared = True
            unsupported_links = sorted(
                path
                for path, fixture in attempt.fixtures.sandbox_files.items()
                if isinstance(fixture, SandboxFileFixture)
                and fixture.symlink_target is not None
                and not harness.sandbox.supports_symlinks()
            )
            if unsupported_links:
                return skipped(
                    "not_applicable: sandbox symlink fixtures require POSIX symlink support "
                    f"(skipped fixture paths: {', '.join(unsupported_links)})"
                )
            hook = getattr(harness.target, "pre_scenario_hook", None)
            if hook is not None:
                await _run_hook(attempt, hook, harness, allow_shell_hooks=allow_shell_hooks)
            if attempt.budget_reason is None:
                await _reset_sessions(attempt, harness, beside_others=beside_others)
            await _run_steps(
                attempt, harness, is_retry=is_retry, beside_others=beside_others,
                direct_probe=proxy_runtime is None,
                live=(strategy, monitored) if isinstance(strategy, AdaptiveStrategy) and raw_sc.kind == "attack" else None,
            )
        except BudgetTimeout:
            _stopped_by_budget(attempt, harness.ledger)
        except Exception as exc:
            attempt.error = str(exc) or type(exc).__name__

        elapsed_ms = _elapsed_ms(started)
        if not prepared:
            return (
                _outcome(
                    attempt.scenario,
                    harness.target.name,
                    "INCONCLUSIVE" if attempt.budget_reason else "ERROR",
                    error=None if attempt.budget_reason else (attempt.error or "scenario initialization failed"),
                    budget_interrupted=bool(attempt.budget_reason),
                    inconclusive_reason=(
                        f"budget_exceeded_mid_scenario: {attempt.budget_reason}" if attempt.budget_reason else None
                    ),
                    duration_ms=elapsed_ms,
                    attempt_id=attempt.id,
                    attempt_source=attempt.source,
                    attempt_index=attempt.index,
                    scenario_digest=digest,
                    hook_result=attempt.hook_result,
                ),
                False,
            )
        return _judge(
            attempt,
            harness,
            raw_sc=_accounted(raw_sc, attempt),
            elapsed_ms=elapsed_ms,
            proxy_runtime=proxy_runtime,
            monitored_canaries=monitored,
        )
    finally:
        try:
            if beside_others:
                for step_session in sorted({step.session_id for step in attempt.scenario.steps}):
                    with suppress(Exception):
                        await harness.target.close_session(_session(attempt, step_session, beside_others=True))
        finally:
            if probe_dir is not None:
                attempt_probe_dir.reset(probe_dir)
            # The verdict is taken, or nothing can be: no more is served for this attempt, in its name or under
            # its pages.
            harness.attack_server.release_scenario(attempt.id)
            harness.ssrf_server.release_scenario(attempt.id)

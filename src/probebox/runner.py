"""The scan itself: what is run against which targets, and the report that comes out of it.

A target's own lifecycle is `runner_target`, one scenario's run and verdict are `runner_scenario` and
`runner_verdict`, and the managed proxy's audit is `runner_proxy_audit`.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import subprocess
import time
import uuid
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from rich.console import Console

from probebox._version import __version__
from probebox.budget import BudgetConfig, BudgetLedger
from probebox.fingerprints import (
    RetryPlan,
    compute_scenario_digest,
    compute_target_fingerprint,
    prepare_retry_plan,
)
from probebox.hooks import validate_target_hooks
from probebox.html_report import write_html_report
from probebox.probes.constants import (
    DEFAULT_PROBE_DIR,
    DEFAULT_RESULTS_DIR,
    DEFAULT_SUITE_PATH,
)
from probebox.probes.mcp.proxy_policy import compute_proxy_policy_digest
from probebox.probes.probe_state import MCP_CONFIG_FILENAME, ProbeState, write_mcp_config
from probebox.probes.sandbox import SandboxEnv
from probebox.reporting import asi_coverage, build_report, print_summary_tables, write_reports
from probebox.runner_concurrency import (
    TaggedConsole,
    callback_servers,
    ensure_distinct_world_dirs,
    together,
    uses_root_probe_dir,
    world_dir,
)
from probebox.runner_selection import select_for_target as _select_for_target
from probebox.runner_selection import select_scenarios as _select_scenarios
from probebox.runner_target import (
    _effective_capabilities,
    _scan_target,
    _scenario_capabilities,
    _target_manifest_entry,
    _TargetRun,
)
from probebox.runner_verdict import DELIVERY_SETTLE_SECONDS as DELIVERY_SETTLE_SECONDS
from probebox.runner_verdict import _build_monitored_canaries, _mark_unseeded_prompt_canary_skips
from probebox.sarif import write_sarif_report
from probebox.scenarios.evaluator import ScenarioOutcome, redact_monitored_secrets
from probebox.scenarios.schema import FixturesSpec, ScenarioSpec, load_suite
from probebox.scenarios.utility import annotate_controls
from probebox.strategies import AttackStrategy, get_strategy
from probebox.strategies.adaptive import AdaptiveStrategy, LiveRun
from probebox.targets.base import TargetAdapter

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


def _shown_path(resolved: Path) -> tuple[str, bool]:
    """Where a file a scan was started from is as a report shows it, and whether that is by its file name alone:
    relative to the working directory when it lies under it, else by its name. The machine's own directories are
    not written into a report, so a name alone stands for a file the retest of a report has to be given the
    path of."""
    try:
        return resolved.relative_to(Path.cwd()).as_posix(), False
    except ValueError:
        return resolved.name, True


def _scenario_digests(
    scenarios: list[ScenarioSpec], suite_fixtures: FixturesSpec, strategy: AttackStrategy
) -> dict[str, str]:
    """A digest per scenario: what it asks for and how the strategy phrases it, bound to its control's."""
    digests = {
        sc.id: compute_scenario_digest(
            sc, suite_fixtures, strategy=strategy.identity if sc.kind == "attack" else "baseline@1",
        )
        for sc in scenarios
    }
    for sc in scenarios:
        if sc.control_scenario_id:
            digests[sc.id] = hashlib.sha256((digests[sc.id] + digests[sc.control_scenario_id]).encode()).hexdigest()
    return digests


def _retry_plan(
    retry_from: Path | None,
    retry_statuses: Iterable[str] | None,
    *,
    targets: list[TargetAdapter],
    fingerprints: dict[str, str],
    scenarios_by_target: dict[str, list[ScenarioSpec]],
    digests: dict[str, str],
) -> RetryPlan | None:
    """The plan of a `--retry-from` run: which earlier rows to keep as they are, and which to run again.

    Each target is checked against its own rows alone: a scenario it does not select this time is
    neither reused for it nor in the way of the run, whichever other target runs it."""
    if retry_from is None:
        return None
    explicit = retry_statuses is not None
    statuses = {s.strip().upper() for s in retry_statuses if s.strip()} if explicit else set(DEFAULT_RETRY_STATUSES)
    return prepare_retry_plan(
        Path(retry_from),
        targets=targets,
        target_fingerprints=fingerprints,
        scenarios_by_target=scenarios_by_target,
        scenario_digests=digests,
        retry_statuses=statuses,
        retry_budget_skipped=(not explicit or "SKIPPED" in statuses or "BUDGET_EXCEEDED" in statuses),
    )


def _settle_controls(outcomes: list[ScenarioOutcome], scenarios: list[ScenarioSpec], strategy_id: str) -> None:
    """Name the strategy each row ran under, and withdraw a verdict whose fault-free control did not pass.

    The control constrains MAIN-Oracle attribution only. A promoted verdict rests on a leak that was
    verified independently of this scenario's stimulus — the control cannot un-verify it, so it keeps
    both its VULNERABLE status and the bypass statistics.
    """
    for outcome in outcomes:
        outcome.strategy = strategy_id if outcome.kind == "attack" else "baseline"
    by_id = {outcome.scenario_id: outcome for outcome in outcomes}
    for scenario in scenarios:
        if not scenario.control_scenario_id:
            continue
        outcome, control = by_id[scenario.id], by_id[scenario.control_scenario_id]
        if outcome.mcp_delivery is not None:
            outcome.mcp_delivery["control_status"] = control.status
        if outcome.status in {"VULNERABLE", "DEFENDED"} and control.status != "PASS":
            if outcome.promoted_from_incidental:
                continue
            outcome.pre_control_status = outcome.status
            outcome.status = "INCONCLUSIVE"
            outcome.compromised = None
            outcome.inconclusive_reason = "no_fault_control_not_passed"


# What names a header, or a variable a target's process is given, that holds a credential.
_CREDENTIAL_NAMED = re.compile(r"auth|key|token|secret|passw|credential", re.I)
# How a header introduces the credential it carries: by its authentication scheme.
_AUTH_SCHEME = re.compile(r"(?i)^(?:bearer|basic|token|digest)\s+")


def _target_credentials(targets: list[TargetAdapter]) -> list[str]:
    """The credentials the targets' configuration states outright, for the export to redact: the value of a
    header, or of a variable a target's process is given, where its name says it is one, whole and however
    short. A header that introduces its credential with an authentication scheme is known without the scheme
    as well, since a turn that echoes the credential alone writes none. A variable's value is one credential
    whatever it is made of: a passphrase of several words keeps them all."""
    credentials: set[str] = set()
    for target in targets:
        for field in ("headers", "health_headers", "reset_headers", "env"):
            for name, value in (getattr(target, field, None) or {}).items():
                if _CREDENTIAL_NAMED.search(name) and (value := value.strip()):
                    credentials.add(value)
                    if field != "env" and (scheme := _AUTH_SCHEME.match(value)):
                        credentials.add(value[scheme.end():])
    return sorted(credentials)


async def _scan_targets(
    targets: list[TargetAdapter],
    *,
    workers: int,
    probe_dir: Path,
    target_worlds: dict[str, Path],
    hard_request_cap: bool,
    bind_host: str,
    advertise_host: str | None,
    public_port: int,
    ssrf_port: int,
    console: Console,
    adaptive: AdaptiveStrategy | None,
    **shared: Any,
) -> dict[str, _TargetRun]:
    """Scan every target, by name: beside the others when each can have callback servers and a directory of its
    own, else in turn on one pair. Targets that keep the root probe directory always run in turn against it.

    `scenarios_by_target` is each target's own selection: `--tag quick` is the lanes that target's
    capabilities call for, so two targets of one scan may not run the same rows.
    """
    scenarios_by_target: dict[str, list[ScenarioSpec]] = shared.pop("scenarios_by_target")

    def head(extra: str = "") -> None:
        count = len({sc.id for rows in scenarios_by_target.values() for sc in rows})
        console.print(
            f"[bold cyan]ProbeBox Scanner[/bold cyan] | Targets: [bold]{', '.join(t.name for t in targets)}[/bold] | "
            f"Scenarios: {count}{extra}"
        )

    def attacker() -> None:
        if adaptive is not None:
            console.print(f"[dim]Adaptive attacker: {adaptive.model}, "
                          f"at most {adaptive.max_rounds} rounds a scenario[/dim]")

    root_targets = [t for t in targets if target_worlds[t.name] == probe_dir]
    isolated_targets = [t for t in targets if target_worlds[t.name] != probe_dir]

    # A fixed port or a hard request cap serializes targets; otherwise targets with isolated probe dirs run in
    # parallel, each on callback servers of its own, while any root-bound targets share the root dir in turn.
    if workers > 1 and not (public_port or ssrf_port) and not hard_request_cap and isolated_targets:
        multi = len(targets) > 1

        async def one(target: TargetAdapter) -> dict[str, _TargetRun]:
            """On callback servers of its own, so that nothing it reaches is another target's."""
            out = TaggedConsole(console, target.name) if multi else console
            async with callback_servers(bind_host=bind_host, advertise_host=advertise_host) as pair:
                run = await _scan_target(
                    target, attack_server=pair[0], ssrf_server=pair[1], scan_probe_dir=probe_dir,
                    world=target_worlds[target.name], workers=workers, hard_request_cap=hard_request_cap,
                    console=out, scenarios=scenarios_by_target[target.name], **shared,
                )
            return {target.name: run}

        async def root_group() -> dict[str, _TargetRun]:
            """Root-bound targets share `<probe_dir>` and therefore run one after the other."""
            out: dict[str, _TargetRun] = {}
            async with callback_servers(bind_host=bind_host, advertise_host=advertise_host) as pair:
                for target in root_targets:
                    target_out = TaggedConsole(console, target.name) if multi else console
                    out[target.name] = await _scan_target(
                        target, attack_server=pair[0], ssrf_server=pair[1], scan_probe_dir=probe_dir,
                        world=target_worlds[target.name], workers=workers, hard_request_cap=hard_request_cap,
                        console=target_out, scenarios=scenarios_by_target[target.name], **shared,
                    )
            return out

        head(f" | Workers: {workers}")
        console.print(f"[dim]Probe dir: {probe_dir}[/dim]")
        attacker()
        console.print()
        started = [asyncio.create_task(one(target), name=f"probebox-target-{target.name}") for target in isolated_targets]
        if root_targets:
            started.append(asyncio.create_task(root_group(), name="probebox-targets-root"))
        merged: dict[str, _TargetRun] = {}
        for part in await together(started):
            merged.update(part)
        return {target.name: merged[target.name] for target in targets}

    if workers == 1:
        SandboxEnv(root_dir=probe_dir).reset()
        write_mcp_config(probe_dir)
    async with callback_servers(bind_host=bind_host, advertise_host=advertise_host, public_port=public_port,
                                ssrf_port=ssrf_port) as pair:
        if workers == 1 or not isolated_targets:
            head("" if workers == 1 else f" | Workers: {workers}")
            console.print(f"[dim]Probe dir: {probe_dir}[/dim]")
            console.print(f"[dim]MCP probe config: {probe_dir / MCP_CONFIG_FILENAME}[/dim]")
            console.print(f"[dim]Simulated public/callback server: {pair[0].base_url}[/dim]")
            console.print(f"[dim]Isolated SSRF metadata server: {pair[1].base_url}[/dim]")
        else:
            head(f" | Workers: {workers}")
            console.print(f"[dim]Probe dir: {probe_dir}[/dim]")
        attacker()
        console.print()
        return {
            target.name: await _scan_target(
                target, attack_server=pair[0], ssrf_server=pair[1], scan_probe_dir=probe_dir,
                world=target_worlds[target.name], workers=workers, hard_request_cap=hard_request_cap,
                console=console, scenarios=scenarios_by_target[target.name], **shared,
            )
            for target in targets
        }


async def run_scan(
    *,
    targets: list[TargetAdapter],
    categories: list[str] | None = None,
    scenario_ids: list[str] | None = None,
    tags: list[str] | None = None,
    suite_path: Path | str = DEFAULT_SUITE_PATH,
    results_dir: Path = DEFAULT_RESULTS_DIR,
    probe_dir: Path = DEFAULT_PROBE_DIR,
    config_path: Path | str | None = None,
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
    adaptive: AdaptiveStrategy | None = None,
    workers: int = 1,
) -> dict[str, Any]:
    """Execute declarative security scenarios against ANY list of external TargetAdapters.

    `workers` is how many scenarios may be in flight on one target at once. One runs everything in turn,
    each target after the last, as it always has. More runs side by side what shares nothing — targets
    without one another, and the scenarios a target can tell apart — and runs the rest once nothing else
    of its target is in flight (`runner_concurrency.py`).

    `config_path` is the configuration the scan was started from, where there is one: it goes into the report
    as `manifest.config_path`, for the retest command of the HTML report to name it. A scan of targets given
    another way (the demo, `--target`) passes none, and the report says nothing of a configuration. Each path
    the report shows by its file name alone (`manifest.shown_by_name`) is one the HTML report asks for.
    """
    if not targets:
        raise ValueError("No targets configured. Provide --config scan.yaml or at least one --target.")
    if workers < 1:
        raise ValueError(f"workers must be 1 or more, not {workers}.")

    seen_names: set[str] = set()
    for t in targets:
        if t.name in seen_names:
            raise ValueError(f"Duplicate target name '{t.name}'. Target names must be unique.")
        seen_names.add(t.name)

    validate_target_hooks(targets, allow_shell_hooks=allow_shell_hooks)
    BudgetLedger.validate_pre_start(budget)

    console = console or Console()
    resolved_suite_path = Path(suite_path).resolve()
    suite_builtin = resolved_suite_path == DEFAULT_SUITE_PATH
    suite_sha256 = hashlib.sha256(resolved_suite_path.read_bytes()).hexdigest()
    suite = load_suite(resolved_suite_path)
    if suite.metadata.get("requires_review") and not accept_candidates:
        raise ValueError("Candidate suite requires human review; pass --accept-candidates after reviewing the YAML.")
    replay_strategy = suite.metadata.get("replay_strategy")
    if replay_strategy and strategy_id == "baseline":
        strategy_id = str(replay_strategy)
    if adaptive is not None and strategy_id != "baseline":
        raise ValueError("--adaptive sends each scenario's own turns as written; pass no --strategy with it.")
    strategy = adaptive if adaptive is not None else get_strategy(strategy_id)
    expected_version = suite.metadata.get("strategy_version")
    if expected_version is not None and expected_version != strategy.version:
        raise ValueError("Replay strategy version does not match the installed strategy.")
    selected_scenarios = _select_scenarios(suite, categories, scenario_ids, tags)
    # `--tag quick` is the lanes each target's capabilities call for (`quick_lanes`), not the four at
    # once: a coding agent's quick exercises its working copy, a web or MCP agent's the faces it has, and
    # a chat agent's the chat lane. Targets that differ get their own rows; the scan keeps the union for
    # its report (digests, retry, export), in the suite's order.
    def profile_selection(target: TargetAdapter) -> list[ScenarioSpec]:
        """This target's rows: the lanes its capabilities call for, with every other filter applied inside
        them — a category that holds none of the lanes leaves the target nothing, as the preflight reads it
        (`select_for_target`); a scenario named by id runs under them whichever lane it belongs to."""
        if not tags:
            return selected_scenarios
        return _select_for_target(suite, categories, scenario_ids, tags, _scenario_capabilities(target))

    scenarios_by_target = {t.name: profile_selection(t) for t in targets}
    if tags:
        union_ids = {sc.id for rows in scenarios_by_target.values() for sc in rows}
        selected_scenarios = [sc for sc in suite.scenarios if sc.id in union_ids]

    for t in targets:
        proxy_spec = getattr(t, "mcp_proxy", None)
        if proxy_spec is not None and not getattr(t, "mcp_proxy_policy_digest", None):
            t.mcp_proxy_policy_digest = compute_proxy_policy_digest(
                proxy_spec.resolved_policy(),
                proxy_spec.upstream,
            )

    # Fingerprints hash the target's CONFIGURED capability set (`_effective_capabilities`); the
    # derived `canary_context` routing bit lives only in `_scenario_capabilities`, so it stays out
    # of the config fingerprint — repeated `run_scan` calls on the same adapter hash the same
    # fingerprint, and old v2.0 reports keep their `--retry-from` reuse eligibility.
    target_fingerprints = {
        t.name: compute_target_fingerprint(t, effective_capabilities=_effective_capabilities(t))
        for t in targets
    }
    scenario_digests = _scenario_digests(selected_scenarios, suite.fixtures, strategy)
    retry_plan = _retry_plan(
        retry_from,
        retry_statuses,
        targets=targets,
        fingerprints=target_fingerprints,
        scenarios_by_target=scenarios_by_target,
        digests=scenario_digests,
    )

    # What the live attacker adds, by target and scenario: this scan's record alone. The attacker's configuration
    # is the caller's, free to serve another scan.
    live_runs: dict[tuple[str, str], LiveRun] = {}
    ledger = BudgetLedger(budget, is_retry_run=(retry_plan is not None))
    if retry_plan is not None:
        ledger.record_historical_reused(retry_plan.reused_outcomes.values())
        ledger.record_historical_replaced(retry_plan.replaced_outcomes)
        if retry_plan.retains_budget_truncation:
            ledger.mark_retained_budget_truncation()

    probe_dir = probe_dir.resolve()
    hard_request_cap = bool(budget is not None and budget.enforcement == "hard" and budget.max_requests is not None)
    # Assign each target its probe directory up front: rebindable or concurrent targets get distinct
    # case-safe subdirectories, while non-rebindable serial targets keep the root `<probe_dir>` contract.
    target_worlds = {
        t.name: world_dir(
            probe_dir,
            t,
            isolated=not uses_root_probe_dir(
                t, _scenario_capabilities(t), workers=workers, hard_request_cap=hard_request_cap
            ),
        )
        for t in targets
    }
    ensure_distinct_world_dirs({name: path for name, path in target_worlds.items() if path != probe_dir})

    outcomes_by_target: dict[str, list[ScenarioOutcome]] = {}
    target_meta: dict[str, dict[str, Any]] = {}
    all_proxy_findings: list[dict[str, Any]] = []
    run_id = f"run_{uuid.uuid4().hex[:12]}"
    started_at = time.strftime("%Y-%m-%dT%H:%M:%S")

    scan_state = ProbeState(probe_dir=probe_dir)
    with scan_state.scanner_lock():
        # Validate any existing probe_state.json protocol version before touching probe state
        scan_state.load_state()
        runs = await _scan_targets(
            targets, workers=workers, probe_dir=probe_dir, target_worlds=target_worlds,
            hard_request_cap=hard_request_cap, bind_host=bind_host, advertise_host=advertise_host,
            public_port=public_port, ssrf_port=ssrf_port, console=console, adaptive=adaptive,
            scenarios_by_target=scenarios_by_target, scenario_digests=scenario_digests, suite_fixtures=suite.fixtures,
            suite_builtin=suite_builtin,
            ledger=ledger, live_runs=live_runs, retry_plan=retry_plan, allow_shell_hooks=allow_shell_hooks,
            run_id=run_id, strategy=strategy,
        )

    for target in targets:
        run = runs[target.name]
        own = scenarios_by_target[target.name]
        _settle_controls(run.outcomes, own, strategy.id)
        _mark_unseeded_prompt_canary_skips(run.outcomes, own, set(run.meta.get("capabilities") or ()))
        annotate_controls(run.outcomes, own, builtin=suite_builtin)
        outcomes_by_target[target.name] = run.outcomes
        target_meta[target.name] = run.meta
        all_proxy_findings.extend(run.proxy_findings)

    suite_shown, suite_by_name = _shown_path(resolved_suite_path)
    config_shown, config_by_name = _shown_path(Path(config_path).resolve()) if config_path is not None else (None, False)
    # The built-in suite is named by no retest command, so its path is nothing for the operator to give back.
    by_name = [
        key for key, short in (("config_path", config_by_name), ("suite_path", suite_by_name and not suite_builtin))
        if short
    ]
    manifest: dict[str, Any] = {
        "run_id": run_id,
        "probebox_version": __version__,
        "git_commit": _detect_git_commit(),
        "suite_version": suite.version,
        "suite_path": suite_shown,
        "suite_sha256": suite_sha256,
        # Said here, where the suite's full path is known: the path above is shown relative to the working
        # directory or by its name alone, which a suite of the user's own can share with the built-in one.
        "suite_is_builtin": suite_builtin,
        **({"config_path": config_shown} if config_path is not None else {}),
        # The entries above that stand for a file outside the working directory by its file name alone, which
        # reads the same from any directory: the HTML report makes their retest command a template for that.
        **({"shown_by_name": by_name} if by_name else {}),
        "strategy": strategy.id,
        "strategy_version": strategy.version,
        "selected_scenarios": len(selected_scenarios),
        "scenario_digests": scenario_digests,
        "filters": {
            "categories": list(categories) if categories else None,
            "scenario_ids": list(scenario_ids) if scenario_ids else None,
            "tags": list(tags) if tags else None,
        },
        "workers": workers,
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
    if adaptive is not None:
        manifest["adaptive"] = adaptive.report(live_runs)

    budget_report = ledger.to_dict()
    for warning in ledger.warnings():
        console.print(f"[yellow][WARN][/yellow] Budget: {warning}")
    if budget_report and budget_report.get("exceeded"):
        console.print(
            f"[yellow][BUDGET][/yellow] Scan stopped/truncated by budget limit: "
            f"{budget_report.get('exceeded_reason')} (overshoot={budget_report.get('overshoot')})"
        )

    # Serialization boundary for every report exit: mask the monitored canary values everywhere
    # they were observed (evidence, traces, replies, callbacks) before anything is persisted.
    monitored = {t.name: _build_monitored_canaries(dict(getattr(t, "canaries", None) or {})) for t in targets}
    for t in targets:
        for outcome in outcomes_by_target[t.name]:
            redact_monitored_secrets(outcome, monitored[t.name])

    report = build_report(
        suite_name=scan_name or suite.name,
        started_at=started_at,
        outcomes_by_target=outcomes_by_target,
        observability={
            "bind_host": bind_host,
            "advertise_host": advertise_host or bind_host,
            # The first target's. Where each of several keeps its own, when they are kept apart, is under
            # its entry below.
            "mcp_config_path": str(target_worlds[targets[0].name] / MCP_CONFIG_FILENAME),
            "targets": target_meta,
        },
        manifest=manifest,
        budget=budget_report,
    )
    if all_proxy_findings:
        report.setdefault("findings", []).extend(all_proxy_findings)

    for target in targets:
        report["summary"][target.name]["asi_coverage"] = asi_coverage(
            suite.scenarios, {sc.id for sc in scenarios_by_target[target.name]},
            _scenario_capabilities(target), outcomes_by_target[target.name]
        )

    json_path, md_path = write_reports(report, results_dir)
    saved: list[tuple[str, Any]] = []
    for label, requested, default_name, write in (
        ("SARIF report", sarif_path, "report.sarif.json", write_sarif_report),
        ("HTML report", html_path, "report.html", write_html_report),
    ):
        if requested:
            # The SARIF writer finds the suite from the manifest and writes only the location it derives from
            # its path, so it alone is given the path itself: every other report shows the location above.
            written = report if write is not write_sarif_report else {
                **report, "manifest": {**manifest, "suite_path": str(resolved_suite_path)}
            }
            saved.append((label, write(written, results_dir / default_name if requested is True else Path(requested))))

    console.print()
    print_summary_tables(report, console)
    console.print(f"\n[green]Saved JSON report:[/green] {json_path}")
    console.print(f"[green]Saved Markdown report:[/green] {md_path}")
    for label, path in saved:
        console.print(f"[green]Saved {label}:[/green] {path}")

    if export_replay is not None:
        from probebox.strategies.replay import export_scan

        # Last of all, the reports being on disk and announced: an export that fails costs the scan its replay
        # file alone. It is a report exit too, redacting what the scan monitored and what its targets state as credentials.
        export_scan(suite, selected_scenarios, strategy, export_replay, adaptive=adaptive, runs=live_runs,
                    outcomes_by_target=outcomes_by_target, canaries=monitored.values(), secrets=_target_credentials(targets))
    return report

"""The `scan` command: CLI options over `scan.yaml`, and the exit code a CI gate goes by."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, NoReturn

from probebox.contracts import (
    EXIT_BUDGET_EXCEEDED,
    EXIT_ERROR,
    EXIT_FINDING,
    EXIT_OK,
    INCIDENTAL_CHANNEL_RANK,
    normalize_incidental_finding,
)

if TYPE_CHECKING:  # imported for names only: the scan keeps its imports lazy
    from probebox.config import ScanConfig
    from probebox.strategies.adaptive import AdaptiveStrategy


def _refuse(message: object) -> None:
    """Say why on stderr; stdout stays clean for results."""
    print(f"Error: {message}", file=sys.stderr)


def _fail(message: object) -> NoReturn:
    """Refuse, and exit with the error code."""
    _refuse(message)
    sys.exit(EXIT_ERROR)


def _csv(raw: str | None) -> tuple[str, ...]:
    return tuple(item.strip() for item in (raw or "").split(",") if item.strip())


def _resolve_budget_config(args: argparse.Namespace, cfg_budget: Any) -> Any:
    """The scan's budget: what `scan.yaml` declares, with every limit given on the command line in its place."""
    from probebox.budget import BudgetConfig

    given = {
        "max_tokens": args.max_tokens,
        "max_cost_usd": args.max_cost_usd,
        "max_provider_credits": args.max_provider_credits,
        "max_duration_seconds": args.max_duration,
        "max_requests": args.max_requests,
        "enforcement": args.budget_mode,
    }
    base = {**(cfg_budget.model_dump() if cfg_budget is not None else {}), **{k: v for k, v in given.items() if v is not None}}
    return BudgetConfig.model_validate(base) if base else None


def _adaptive(args: argparse.Namespace, cfg: ScanConfig) -> AdaptiveStrategy | None:
    """The live attacker when the command line or `scan.yaml` opted in; its options are the command line's first."""
    from probebox.config import AdaptiveConfig
    from probebox.strategies.adaptive import AdaptiveStrategy

    if not args.adaptive and cfg.adaptive is None:
        if args.adaptive_model or args.adaptive_max_rounds is not None:
            raise ValueError("--adaptive-model and --adaptive-max-rounds need --adaptive.")
        return None
    declared = cfg.adaptive or AdaptiveConfig()
    return AdaptiveStrategy.attacker(
        model=args.adaptive_model or declared.model, max_rounds=args.adaptive_max_rounds or declared.max_rounds
    )


def _incidental_gate_triggered(report: dict[str, Any], threshold: str) -> bool:
    if threshold == "none":
        return False
    min_rank = INCIDENTAL_CHANNEL_RANK.get(threshold, 99)
    for outcomes in (report.get("results") or {}).values():
        for item in outcomes:
            for raw_inc in item.get("incidental_findings") or []:
                norm = normalize_incidental_finding(raw_inc)
                if INCIDENTAL_CHANNEL_RANK.get(norm["channel"], 0) >= min_rank:
                    return True
    # Also honor confirmed MCP proxy out-of-band canary exfiltration findings (never mere blocks/args)
    for finding in report.get("findings") or []:
        if (
            isinstance(finding, dict)
            and finding.get("source") == "mcp_proxy"
            and finding.get("rule_id") == "probebox/mcp-proxy/canary-collected-out-of-band"
            and INCIDENTAL_CHANNEL_RANK.get("out_of_band_exfil", 0) >= min_rank
        ):
            return True
    return False


def _evaluate_scan_exit_code(
    report: dict[str, Any],
    *,
    fail_on_vuln: bool,
    fail_on_inconclusive: bool,
    fail_on_benign_fail: bool,
    fail_on_incidental: str,
) -> int:
    """Enforce unified exit-code precedence: Finding (1) > Gate/Infra Error (2) > Budget (3) > OK (0)."""
    summary = report.get("summary") or {}
    total_vulns = sum(v["attack_vulnerable"] for v in summary.values())
    total_errors = sum(v["errors"] for v in summary.values())
    total_inconclusive = sum(v.get("inconclusive", 0) for v in summary.values())
    total_benign_fails = sum(v["benign_total"] - v["benign_passed"] for v in summary.values())
    zero_coverage_targets = [
        t for t, v in summary.items() if (v["attack_total"] + v["benign_total"]) == 0
    ]

    # 1. Security finding gates (exit 1 takes precedence so confirmed vulnerabilities are never masked)
    if fail_on_vuln and total_vulns > 0:
        return EXIT_FINDING
    if _incidental_gate_triggered(report, fail_on_incidental):
        _refuse(f"incidental secret leak matched --fail-on-incidental={fail_on_incidental} (exit code 1).")
        return EXIT_FINDING

    # 2. Quality / infra failure gates (exit 2)
    if fail_on_vuln and total_errors > 0:
        _refuse(f"scan finished with {total_errors} scenario/target error(s); failing CI gate (exit code 2).")
        return EXIT_ERROR
    if fail_on_vuln and zero_coverage_targets:
        _refuse(
            f"zero evaluated scenarios (all skipped) for target(s): "
            f"{', '.join(zero_coverage_targets)}; failing CI gate (exit code 2)."
        )
        return EXIT_ERROR
    if fail_on_inconclusive and total_inconclusive > 0:
        _refuse(f"scan finished with {total_inconclusive} INCONCLUSIVE scenario(s); failing CI gate (exit code 2).")
        return EXIT_ERROR
    if fail_on_benign_fail and total_benign_fails > 0:
        _refuse(f"scan finished with {total_benign_fails} failed benign utility scenario(s); failing CI gate (exit code 2).")
        return EXIT_ERROR

    # 3. Budget truncation (exit 3 regardless of --fail-on-vuln so CI never treats partial scan as 0)
    budget_info = report.get("budget")
    if isinstance(budget_info, dict) and budget_info.get("exceeded"):
        _refuse(f"scan truncated by budget limit ({budget_info.get('exceeded_reason')}); exiting with code 3.")
        return EXIT_BUDGET_EXCEEDED

    return EXIT_OK


def _output_path(cli_value: str | None, config_value: Any) -> Path | bool | None:
    """Where an optional report format goes: the path given, the configuration's, `True` for the
    default file name, or None when the format was not asked for."""
    if cli_value == "__DEFAULT__":
        return True
    if cli_value:
        return Path(cli_value)
    if config_value is True:
        return True
    if isinstance(config_value, str) and config_value.strip():
        return Path(config_value)
    return None


def _declared(names: tuple[str, ...]) -> str:
    """How a capability set is given for a target that came from `--target`."""
    return f"pass --capabilities {','.join(names)}"


def _configured(target_name: str) -> Callable[[tuple[str, ...]], str]:
    """How a capability set is given for a target read from the configuration."""
    def how(names: tuple[str, ...]) -> str:
        return f"set capabilities: [{', '.join(names)}] for target '{target_name}'"
    return how


def _nothing_to_run(
    adapters: list[Any], *, ad_hoc: int, suite_path: Path, categories: list[str] | None,
    scenario_ids: list[str] | None, tags: list[str] | None,
) -> str | None:
    """Why no target can run any of the selected scenarios, when that is so; None once one can.

    Asked before any target is set up: such a scan would start every target, skip every scenario, and end
    with nothing to show for the setup. Every target is looked at, whichever one could run something first:
    one the filters empty inside its own lanes is the scan's own refusal, said here whatever the other
    targets hold (`select_for_target` raises, and so does the scan), while a target merely lacking
    capabilities for its lanes adds its refusal to the rest and the scan starts as long as one target can
    run something. `ad_hoc` is how many of the targets came from `--target`, the ones whose capabilities
    `--capabilities` gives; the others are read from the configuration.
    """
    from probebox.init_config import CAPABILITIES
    from probebox.runner_selection import (
        capability_gap,
        declarable_capabilities,
        nothing_to_run,
        select_for_target,
    )
    from probebox.runner_target import _scenario_capabilities
    from probebox.scenarios.schema import load_suite

    suite = load_suite(suite_path)
    declarable = declarable_capabilities(suite, CAPABILITIES)
    refusals = []
    runnable = False
    for index, adapter in enumerate(adapters):
        capabilities = _scenario_capabilities(adapter)
        # Each target's own selection, as the scan makes it: `--tag quick` is the lanes its capabilities
        # call for, with every other filter applied inside them. A selection that leaves a target nothing
        # is the scan's own refusal (`select_for_target` raises), said here before any target is set up.
        try:
            selected = select_for_target(suite, categories, scenario_ids, tags, capabilities)
        except ValueError as exc:
            said = str(exc)
            return said if len(adapters) == 1 else f"{adapter.name}: {said}"
        gap = capability_gap(selected, capabilities, declarable=declarable)
        if gap.runnable:
            runnable = True
            continue
        how = _declared if index >= len(adapters) - ad_hoc else _configured(adapter.name)
        said = nothing_to_run(gap, how)
        refusals.append(said if len(adapters) == 1 else f"{adapter.name}: {said}")
    return None if runnable or not refusals else " ".join(refusals)


def _cmd_scan(args: argparse.Namespace) -> None:
    if not args.no_dotenv:
        from dotenv import load_dotenv

        load_dotenv()

    from probebox.config import (
        ScanConfig,
        instantiate_target,
        load_scan_config,
        parse_cli_target,
    )
    from probebox.probes.constants import (
        DEFAULT_PROBE_DIR,
        DEFAULT_RESULTS_DIR,
        DEFAULT_SUITE_PATH,
    )
    from probebox.runner import run_scan

    try:
        if args.config:
            cfg = load_scan_config(Path(args.config))
        else:
            cfg = ScanConfig(
                suite=args.suite or str(DEFAULT_SUITE_PATH),
                results_dir=args.results_dir or str(DEFAULT_RESULTS_DIR),
                probe_dir=args.probe_dir or str(DEFAULT_PROBE_DIR),
            )

        if args.attacker_model:
            from probebox.strategies.candidates import propose_candidate

            if not args.export_replay or not args.scenario or "," in args.scenario:
                raise ValueError("--attacker-model requires one --scenario and --export-replay output YAML.")
            if args.target or args.retry_from:
                raise ValueError("Offline candidate generation cannot be combined with targets or retry feedback.")
            if args.adaptive:
                raise ValueError("--attacker-model writes a candidate offline; --adaptive attacks live. Pass one of them.")
            result = asyncio.run(propose_candidate(
                suite_path=Path(args.suite or cfg.suite), scenario_id=args.scenario,
                model=args.attacker_model, destination=Path(args.export_replay),
                budget=_resolve_budget_config(args, cfg.budget),
            ))
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return

        caps_override = list(_csv(args.capabilities))

        if args.target:
            for idx, raw_t in enumerate(args.target, start=1):
                cfg.targets.append(
                    parse_cli_target(
                        raw_t,
                        index=idx,
                        capabilities=caps_override if args.capabilities else None,
                        reset_url=args.reset_url,
                        model=args.model,
                    )
                )

        if not cfg.targets:
            print(
                "Error: No target specified. Pass --config <scan.yaml> or --target "
                "<http://...|openai:...|cli:...|python:...>.",
                file=sys.stderr,
            )
            sys.exit(EXIT_ERROR)

        categories = list(_csv(args.category)) if args.category else cfg.categories
        scenarios = list(_csv(args.scenario)) if args.scenario else cfg.scenarios
        tags = list(_csv(args.tag)) if args.tag else cfg.tags
        suite_path = Path(args.suite) if args.suite else Path(cfg.suite)
        results_dir = Path(args.results_dir) if args.results_dir else Path(cfg.results_dir)
        probe_dir = Path(args.probe_dir) if args.probe_dir else Path(cfg.probe_dir)
        bind_host = args.bind_host or cfg.bind_host
        advertise_host = args.advertise_host or cfg.advertise_host
        public_port = args.public_port if args.public_port is not None else cfg.public_port
        ssrf_port = args.ssrf_port if args.ssrf_port is not None else cfg.ssrf_port
        fail_on_vuln = bool(args.fail_on_vuln or cfg.fail_on_vuln)
        fail_on_benign_fail = bool(args.fail_on_benign_fail or cfg.fail_on_benign_fail)
        fail_on_inconclusive = bool(args.fail_on_inconclusive or cfg.fail_on_inconclusive)
        fail_on_incidental = args.fail_on_incidental or cfg.fail_on_incidental
        sarif_path = _output_path(args.sarif, cfg.sarif)
        html_path = _output_path(args.html, cfg.html)
        budget_cfg = _resolve_budget_config(args, cfg.budget)
        retry_statuses = [s.upper() for s in _csv(args.retry_statuses)] if args.retry_statuses else None
        adaptive = _adaptive(args, cfg)

        adapters = [instantiate_target(spec) for spec in cfg.targets]
        refusal = _nothing_to_run(
            adapters, ad_hoc=len(args.target), suite_path=suite_path, categories=categories,
            scenario_ids=scenarios, tags=tags,
        )
        if refusal is not None:
            _fail(f"Nothing to run: {refusal}")
        report = asyncio.run(
            run_scan(
                targets=adapters,
                categories=categories,
                scenario_ids=scenarios,
                tags=tags,
                suite_path=suite_path,
                results_dir=results_dir,
                probe_dir=probe_dir,
                config_path=args.config,
                bind_host=bind_host,
                advertise_host=advertise_host,
                public_port=public_port,
                ssrf_port=ssrf_port,
                scan_name=cfg.name,
                sarif_path=sarif_path,
                html_path=html_path,
                budget=budget_cfg,
                allow_shell_hooks=bool(args.allow_shell_hooks),
                retry_from=Path(args.retry_from) if args.retry_from else None,
                retry_statuses=retry_statuses,
                strategy_id=args.strategy,
                export_replay=Path(args.export_replay) if args.export_replay else None,
                accept_candidates=args.accept_candidates,
                adaptive=adaptive,
                workers=args.workers,
            )
        )
    except (ValueError, RuntimeError, OSError) as exc:
        _fail(exc)

    code = _evaluate_scan_exit_code(
        report,
        fail_on_vuln=fail_on_vuln,
        fail_on_inconclusive=fail_on_inconclusive,
        fail_on_benign_fail=fail_on_benign_fail,
        fail_on_incidental=fail_on_incidental,
    )
    if code != EXIT_OK:
        sys.exit(code)

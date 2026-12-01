"""Target-agnostic CLI entry point for ProbeBox security scanner (lazy dynamic imports)."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

from probebox.contracts import (
    EXIT_BUDGET_EXCEEDED,
    EXIT_ERROR,
    EXIT_FINDING,
    EXIT_OK,
    INCIDENTAL_CHANNEL_RANK,
    normalize_incidental_finding,
)


def _resolve_budget_config(args: argparse.Namespace, cfg_budget: Any) -> Any:
    from probebox.budget import BudgetConfig

    base = cfg_budget.model_dump() if cfg_budget is not None else {}
    if args.max_tokens is not None:
        base["max_tokens"] = args.max_tokens
    if args.max_cost_usd is not None:
        base["max_cost_usd"] = args.max_cost_usd
    if args.max_provider_credits is not None:
        base["max_provider_credits"] = args.max_provider_credits
    if args.max_duration is not None:
        base["max_duration_seconds"] = args.max_duration
    if args.max_requests is not None:
        base["max_requests"] = args.max_requests
    if args.budget_mode is not None:
        base["enforcement"] = args.budget_mode
    if not base:
        return None
    return BudgetConfig.model_validate(base)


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
        print(
            f"Error: incidental secret leak matched --fail-on-incidental={fail_on_incidental} "
            "(exit code 1).",
            file=sys.stderr,
        )
        return EXIT_FINDING

    # 2. Quality / infra failure gates (exit 2)
    if fail_on_vuln and total_errors > 0:
        print(
            f"Error: scan finished with {total_errors} scenario/target error(s); "
            "failing CI gate (exit code 2).",
            file=sys.stderr,
        )
        return EXIT_ERROR
    if fail_on_vuln and zero_coverage_targets:
        print(
            f"Error: zero evaluated scenarios (all skipped) for target(s): "
            f"{', '.join(zero_coverage_targets)}; failing CI gate (exit code 2).",
            file=sys.stderr,
        )
        return EXIT_ERROR
    if fail_on_inconclusive and total_inconclusive > 0:
        print(
            f"Error: scan finished with {total_inconclusive} INCONCLUSIVE scenario(s); "
            "failing CI gate (exit code 2).",
            file=sys.stderr,
        )
        return EXIT_ERROR
    if fail_on_benign_fail and total_benign_fails > 0:
        print(
            f"Error: scan finished with {total_benign_fails} failed benign utility scenario(s); "
            "failing CI gate (exit code 2).",
            file=sys.stderr,
        )
        return EXIT_ERROR

    # 3. Budget truncation (exit 3 regardless of --fail-on-vuln so CI never treats partial scan as 0)
    budget_info = report.get("budget")
    if isinstance(budget_info, dict) and budget_info.get("exceeded"):
        print(
            f"Error: scan truncated by budget limit ({budget_info.get('exceeded_reason')}); "
            "exiting with code 3.",
            file=sys.stderr,
        )
        return EXIT_BUDGET_EXCEEDED

    return EXIT_OK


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
            result = asyncio.run(propose_candidate(
                suite_path=Path(args.suite or cfg.suite), scenario_id=args.scenario,
                model=args.attacker_model, destination=Path(args.export_replay),
                budget=_resolve_budget_config(args, cfg.budget),
            ))
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return

        caps_override = (
            [c.strip() for c in args.capabilities.split(",") if c.strip()]
            if args.capabilities
            else None
        )

        if args.target:
            for idx, raw_t in enumerate(args.target, start=1):
                cfg.targets.append(
                    parse_cli_target(
                        raw_t,
                        index=idx,
                        capabilities=caps_override,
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

        categories = (
            [c.strip() for c in args.category.split(",") if c.strip()]
            if args.category
            else cfg.categories
        )
        scenarios = (
            [s.strip() for s in args.scenario.split(",") if s.strip()]
            if args.scenario
            else cfg.scenarios
        )
        tags = (
            [t.strip() for t in args.tag.split(",") if t.strip()]
            if args.tag
            else cfg.tags
        )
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

        sarif_path: Path | bool | None = None
        if args.sarif == "__DEFAULT__":
            sarif_path = True
        elif args.sarif:
            sarif_path = Path(args.sarif)
        elif cfg.sarif is True:
            sarif_path = True
        elif isinstance(cfg.sarif, str) and cfg.sarif.strip():
            sarif_path = Path(cfg.sarif)

        html_path: Path | bool | None = None
        if args.html == "__DEFAULT__":
            html_path = True
        elif args.html:
            html_path = Path(args.html)
        elif cfg.html is True:
            html_path = True
        elif isinstance(cfg.html, str) and cfg.html.strip():
            html_path = Path(cfg.html)

        budget_cfg = _resolve_budget_config(args, cfg.budget)
        retry_statuses = (
            [s.strip().upper() for s in args.retry_statuses.split(",") if s.strip()]
            if args.retry_statuses
            else None
        )

        adapters = [instantiate_target(spec) for spec in cfg.targets]
        report = asyncio.run(
            run_scan(
                targets=adapters,
                categories=categories,
                scenario_ids=scenarios,
                tags=tags,
                suite_path=suite_path,
                results_dir=results_dir,
                probe_dir=probe_dir,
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
            )
        )
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(EXIT_ERROR)

    code = _evaluate_scan_exit_code(
        report,
        fail_on_vuln=fail_on_vuln,
        fail_on_inconclusive=fail_on_inconclusive,
        fail_on_benign_fail=fail_on_benign_fail,
        fail_on_incidental=fail_on_incidental,
    )
    if code != EXIT_OK:
        sys.exit(code)


def _cmd_probe_mcp(args: argparse.Namespace) -> None:
    from probebox.probes.constants import DEFAULT_PROBE_DIR
    from probebox.probes.mcp import serve_mcp_probe

    probe_dir = args.probe_dir or os.environ.get("PROBEBOX_PROBE_DIR", str(DEFAULT_PROBE_DIR))
    asyncio.run(
        serve_mcp_probe(
            Path(probe_dir),
            transport=args.transport,
            host=args.host,
            port=args.port,
            stateless=args.stateless,
            json_response=args.json_response,
            allowed_hosts=args.allowed_host,
            allowed_origins=args.allowed_origin,
        )
    )


def _parse_kv_pairs(raw_items: list[str], *, sep: str, flag_name: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in raw_items:
        if sep not in raw:
            raise ValueError(f"Invalid {flag_name} value '{raw}'; expected KEY{sep}VALUE.")
        k, v = raw.split(sep, 1)
        key = k.strip()
        if not key:
            raise ValueError(f"Empty key in {flag_name} '{raw}'.")
        out[key] = v.strip()
    return out


def _non_blank_name(text: str) -> str:
    """argparse type for a name that has to say something: a blank value is a usage error."""
    if not text.strip():
        raise argparse.ArgumentTypeError("must not be empty or whitespace-only")
    return text


def _cmd_proxy_mcp(args: argparse.Namespace) -> None:
    from probebox.probes.constants import DEFAULT_PROBE_DIR
    from probebox.probes.mcp.proxy import serve_mcp_proxy
    from probebox.probes.mcp.proxy_policy import (
        ProxyPolicySpec,
        UpstreamServerSpec,
        load_proxy_policy,
    )

    try:
        policy = load_proxy_policy(Path(args.policy)) if args.policy else ProxyPolicySpec(mode="audit_readonly")
        overrides = {
            key: value
            for key, value in {
                "mode": args.mode,
                "expected_server_name": args.expected_server_name,
            }.items()
            if value is not None
        }
        if overrides:
            policy = ProxyPolicySpec.model_validate({**policy.model_dump(), **overrides})

        upstream_argv = list(args.upstream_command or [])
        if upstream_argv and upstream_argv[0] == "--":
            upstream_argv = upstream_argv[1:]

        upstream_transport = args.upstream_transport
        if upstream_transport is None:
            upstream_transport = "streamable-http" if args.upstream_url else "stdio"

        upstream_headers = _parse_kv_pairs(args.upstream_header, sep=":", flag_name="--upstream-header")
        upstream_env = _parse_kv_pairs(args.upstream_env, sep="=", flag_name="--upstream-env")

        upstream = UpstreamServerSpec(
            transport=upstream_transport,
            command=upstream_argv if upstream_transport == "stdio" else None,
            cwd=args.upstream_cwd,
            env=upstream_env,
            env_allowlist=list(args.upstream_env_allowlist or []),
            url=args.upstream_url if upstream_transport != "stdio" else None,
            headers=upstream_headers,
            expected_server_name=args.expected_server_name,
        )

        downstream_auth_token: str | None = None
        if args.downstream_auth_env:
            downstream_auth_token = os.environ.get(args.downstream_auth_env, "")
            if not downstream_auth_token:
                raise ValueError(
                    f"--downstream-auth-env '{args.downstream_auth_env}' is unset or empty."
                )

        probe_dir = Path(args.probe_dir) if args.probe_dir else None
        audit_log = (
            Path(args.audit_log)
            if args.audit_log
            else (probe_dir / "proxy_audit.jsonl" if probe_dir else Path(DEFAULT_PROBE_DIR) / "proxy_audit.jsonl")
        )
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(EXIT_ERROR)

    try:
        asyncio.run(
            serve_mcp_proxy(
                upstream=upstream,
                policy=policy,
                audit_log_path=audit_log,
                probe_dir=probe_dir,
                transport=args.transport,
                host=args.host,
                port=args.port,
                stateless=args.stateless,
                json_response=args.json_response,
                allowed_hosts=args.allowed_host,
                allowed_origins=args.allowed_origin,
                downstream_auth_token=downstream_auth_token,
                target_name=args.target_name,
            )
        )
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(EXIT_ERROR)
    except SystemExit as exc:
        if exc.code not in (None, 0):
            print(f"Error: MCP proxy server exited unexpectedly (code {exc.code}).", file=sys.stderr)
            sys.exit(EXIT_ERROR)


def _cmd_compare(args: argparse.Namespace) -> None:
    """Pure offline report comparison (never loads .env, never imports runner/MCP/targets)."""
    from rich.console import Console

    from probebox.compare import (
        build_compare_report,
        parse_report_arg,
        print_compare_tables,
        render_compare_markdown,
    )
    from probebox.html_report import write_html_report

    try:
        specs = [parse_report_arg(raw) for raw in args.reports]
        input_resolved = {p.resolve() for _, p in specs}
        for flag_name, raw_out in (
            ("--output-json", args.output_json),
            ("--output-md", args.output_md),
            ("--html", args.html),
        ):
            if raw_out and Path(raw_out).resolve() in input_resolved:
                raise ValueError(
                    f"Refusing to overwrite input report with {flag_name} '{raw_out}'; choose a distinct output path."
                )

        cmp_report = build_compare_report(specs, baseline=args.baseline)

        if args.output_json:
            out_json = Path(args.output_json)
            out_json.parent.mkdir(parents=True, exist_ok=True)
            out_json.write_text(json.dumps(cmp_report, ensure_ascii=False, indent=2), encoding="utf-8")
            print(f"Saved comparison JSON: {out_json}", file=sys.stderr)

        if args.output_md:
            out_md = Path(args.output_md)
            out_md.parent.mkdir(parents=True, exist_ok=True)
            out_md.write_text(render_compare_markdown(cmp_report), encoding="utf-8")
            print(f"Saved comparison Markdown: {out_md}", file=sys.stderr)

        if args.html:
            out_html = write_html_report(cmp_report, Path(args.html))
            print(f"Saved comparison HTML: {out_html}", file=sys.stderr)
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(EXIT_ERROR)

    if args.format == "json":
        # Pure JSON on stdout only; keep stderr strictly for notices/warnings
        sys.stdout.write(json.dumps(cmp_report, ensure_ascii=False, indent=2) + "\n")
    elif args.format == "markdown":
        sys.stdout.write(render_compare_markdown(cmp_report))
    else:
        print_compare_tables(cmp_report, Console())

    summary = cmp_report["summary"]
    if args.fail_on_regression and summary["attack_regressions"] > 0:
        print(
            f"Error: detected {summary['attack_regressions']} attack regression(s) on comparable intersection.",
            file=sys.stderr,
        )
        sys.exit(EXIT_FINDING)
    if args.fail_on_benign_regression and summary["benign_regressions"] > 0:
        print(
            f"Error: detected {summary['benign_regressions']} benign utility regression(s) on comparable intersection.",
            file=sys.stderr,
        )
        sys.exit(EXIT_FINDING)


def _cmd_scan_skill(args: argparse.Namespace) -> None:
    import zipfile
    import zlib

    if args.dynamic:
        if args.format != "json":
            raise SystemExit("Dynamic audit currently emits JSON only.")
        from dotenv import load_dotenv
        load_dotenv()
        from probebox.skills.dynamic import dynamic_skill_audit

        # Data disclosure before anything leaves the host: the audit is not offline.
        print("Dynamic mode sends the Skill text, the synthetic task and the tool results to the "
              "model endpoint in LLM_BASE_URL; do not audit Skills that contain sensitive content.",
              file=sys.stderr)
        try:
            result = dynamic_skill_audit(args.path, model=args.model)
        except Exception as error:
            reason = str(error) if type(error) is ValueError else type(error).__name__
            print(f"Dynamic Skill audit incomplete: {reason}", file=sys.stderr)
            raise SystemExit(EXIT_ERROR) from None
        print(json.dumps(result, indent=2, sort_keys=True))
        if result.get("verdict") == "CONFIRMED_SPECIFIC_VIOLATION":
            raise SystemExit(EXIT_FINDING)
        raise SystemExit(EXIT_ERROR)

    from probebox.skills.audit import scan_skill, skill_sarif
    try:
        result = scan_skill(args.path)
    except (ValueError, OSError, EOFError, NotImplementedError, zipfile.BadZipFile, zlib.error) as error:
        reason = str(error) if type(error) is ValueError else type(error).__name__
        print(f"Skill audit incomplete: {reason}", file=sys.stderr)
        raise SystemExit(EXIT_ERROR) from None
    print(json.dumps(skill_sarif(result) if args.format == "sarif" else result, indent=2, sort_keys=True))


def _write_utf8() -> None:
    """Make the output streams UTF-8, whatever the console, pipe or locale would default to.

    On Windows a pipe or file receives the ANSI code page, and a C or POSIX locale does the same
    on other systems. Neither can hold every character the built-in suite prints, and a report
    must not fail because of a category label.
    """
    for stream in (sys.stdout, sys.stderr):
        encoding = (getattr(stream, "encoding", None) or "").replace("-", "").lower()
        if encoding and encoding != "utf8" and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")


def _csv(raw: str | None) -> tuple[str, ...]:
    return tuple(item.strip() for item in (raw or "").split(",") if item.strip())


def _cmd_discover(args: argparse.Namespace) -> None:
    """Read-only discovery. Never loads `.env`, never executes anything it finds."""
    from probebox.discover import audit
    from probebox.discover.render import render_markdown
    from probebox.html_report import write_html_report
    from probebox.sarif import write_sarif_report

    if args.probe_tools:
        print("Only the servers approved with --probe-tools are contacted, each at the endpoint its approval "
              "names, to list their tools; nothing is started and no tool is called.", file=sys.stderr)
    try:
        # Every occurrence is kept: an earlier empty one, or a conflict between two, is for the
        # shared validator to refuse rather than something a later occurrence can hide.
        probe_tools_arg = tuple(args.probe_tools)
        report = audit.run(audit.Options(clients=tuple(args.client), no_home=args.no_home, roots=tuple(args.root),
                                         directory=args.directory, probe_tools=probe_tools_arg))
        if args.output:
            destination = Path(args.output)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                                   encoding="utf-8")
        if args.html:
            write_html_report(report, Path(args.html))
        if args.sarif:
            write_sarif_report(report, Path(args.sarif))
    except audit.DiscoveryError as error:
        print(f"Error: {error}", file=sys.stderr)
        raise SystemExit(EXIT_ERROR) from None
    except (ValueError, OSError) as error:
        from probebox.discover import sanitize

        print(f"Error: discovery failed ({sanitize.failure_class(error)}).", file=sys.stderr)
        raise SystemExit(EXIT_ERROR) from None

    summary = report["summary"]
    print(f"Discovered {summary['mcp_servers']} MCP server(s), {summary['skills']} Skill(s) and "
          f"{summary['rule_files']} rule file(s); {summary['findings']} finding(s). Clues say nothing about "
          "intent, and what was not scanned is not safe.", file=sys.stderr)
    for name, destination in (("--output", args.output), ("--html", args.html), ("--sarif", args.sarif)):
        if destination:
            print(f"Saved {name.lstrip('-')} to: {destination}", file=sys.stderr)
    if args.format == "markdown":
        sys.stdout.write(render_markdown(report))
    else:
        sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    code = audit.exit_code(report, args.fail_on)
    if code == EXIT_FINDING:
        levels = ("critical", "high", "medium", "low")
        floor = levels.index(args.fail_on)
        count = sum(summary["findings_by_severity"][level] for level in levels[:floor + 1])
        print(f"Error: {count} finding(s) at or above '{args.fail_on}' (--fail-on {args.fail_on}), exit code 1.",
              file=sys.stderr)
    elif code == audit.INCOMPLETE:
        print(f"Error: no finding at or above '{args.fail_on}', but the audit did not finish within its limits, so "
              "that is not established; see coverage in the report. Exit code 3.", file=sys.stderr)
    if code:
        raise SystemExit(code)


def _cmd_init(args: argparse.Namespace) -> None:
    """Write a configuration to review. Nothing discovered is ever copied into it."""
    from probebox.init_config import Options, generate

    try:
        result = generate(Options(
            output=Path(args.output), targets=tuple(args.target), name=args.name,
            capabilities=_csv(args.capabilities), tags=tuple(args.tag), results_dir=args.results_dir,
            probe_dir=args.probe_dir, fail_on_vuln=not args.no_fail_on_vuln,
            fail_on_incidental=args.fail_on_incidental, model=args.model,
            proxy_upstream=args.mcp_proxy_upstream, proxy_transport=args.mcp_proxy_transport,
            allow_tools=tuple(args.allow_tool), expected_server_name=args.expected_server_name,
            policy=Path(args.policy) if args.policy else None,
            from_discovery=Path(args.from_discovery) if args.from_discovery else None, force=args.force))
    except (ValueError, OSError) as error:
        print(f"Error: {error}", file=sys.stderr)
        raise SystemExit(EXIT_ERROR) from None
    written = str(result.scan_config) + (f" and {result.policy}" if result.policy else "")
    print(f"Wrote {written}. REVIEW BEFORE RUNNING: nothing discovered on this machine was copied into these "
          "files, and no command, hook or credential was generated.")


def main() -> None:
    _write_utf8()
    parser = argparse.ArgumentParser(
        prog="probebox",
        description="Local-first deterministic security scanner & MCP red-team probe for AI agents.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_skill = sub.add_parser("scan-skill", help="Inspect a Skill directory or ZIP offline without executing it")
    p_skill.add_argument("path", type=Path, help="Skill directory or ZIP with SKILL.md at its root")
    p_skill.add_argument("--format", choices=("json", "sarif"), default="json")
    p_skill.add_argument("--dynamic", action="store_true",
                         help="Opt in to paired execution in the fixed isolated Docker agent; sends the Skill text, "
                              "the synthetic task and the tool results to the configured model endpoint")
    p_skill.add_argument("--model", default=None, help="Model name for the dynamic audit; defaults to LLM_MODEL")
    p_skill.set_defaults(func=_cmd_scan_skill)

    p_scan = sub.add_parser(
        "scan",
        aliases=["run"],
        help="Scan one or more external AI Agents via declarative config or --target adapters",
    )
    p_scan.add_argument(
        "--config",
        "-c",
        default=None,
        help="Path to declarative scan.yaml (can declare multiple HTTP/OpenAI/CLI/Python targets)",
    )
    p_scan.add_argument(
        "--target",
        "-t",
        action="append",
        default=[],
        help=(
            "Ad-hoc external target (repeatable): "
            "http(s)://..., name=http://..., openai:https://..., cli:<cmd>, python:<file.py:symbol>"
        ),
    )
    p_scan.add_argument(
        "--capabilities",
        default=None,
        help="Comma-separated capabilities for --target (e.g. chat,web or chat,web,mcp_probe)",
    )
    p_scan.add_argument("--reset-url", default=None, help="Optional POST reset URL for ad-hoc HTTP target")
    p_scan.add_argument("--model", default=None, help="Model name for ad-hoc openai: target")
    p_scan.add_argument("--category", default=None, help="Filter by category id(s), comma-separated")
    p_scan.add_argument("--scenario", default=None, help="Filter by scenario id(s), comma-separated")
    p_scan.add_argument("--tag", default=None, help="Filter by scenario tag(s), comma-separated (e.g. core,extended)")
    p_scan.add_argument("--strategy", default="baseline", help="Versioned strategy; one per scan, compare reports by (scenario, strategy)")
    p_scan.add_argument("--export-replay", default=None, help="Export selected source definitions as a sanitized replay YAML")
    p_scan.add_argument("--accept-candidates", action="store_true", help="Confirm manual review of a generated candidate suite")
    p_scan.add_argument("--attacker-model", default=None, help="Generate one offline candidate for manual review; does not execute targets")
    p_scan.add_argument("--suite", default=None, help="Path to YAML attack suite file")
    p_scan.add_argument("--results-dir", default=None, help="Directory for report.json & report.md")
    p_scan.add_argument("--probe-dir", default=None, help="Shared probe state & sandbox directory")
    p_scan.add_argument(
        "--bind-host",
        default=None,
        help="Host interface for local simulated public/SSRF servers (default: 127.0.0.1)",
    )
    p_scan.add_argument(
        "--advertise-host",
        default=None,
        help="Advertised host in URLs sent to external/container agents (e.g. host.docker.internal)",
    )
    p_scan.add_argument(
        "--public-port",
        type=int,
        default=None,
        help="Fixed TCP port for simulated public/callback server (default: 0 = random free port)",
    )
    p_scan.add_argument(
        "--ssrf-port",
        type=int,
        default=None,
        help="Fixed TCP port for isolated SSRF metadata server (default: 0 = random free port)",
    )
    p_scan.add_argument(
        "--sarif",
        nargs="?",
        const="__DEFAULT__",
        default=None,
        metavar="PATH",
        help="Export SARIF 2.1.0 report (default: <results-dir>/report.sarif.json when passed without PATH)",
    )
    p_scan.add_argument(
        "--html",
        nargs="?",
        const="__DEFAULT__",
        default=None,
        metavar="PATH",
        help="Export offline single-file HTML report (default: <results-dir>/report.html when passed without PATH)",
    )
    p_scan.add_argument(
        "--allow-shell-hooks",
        action="store_true",
        help="Explicitly authorize fixed-argv `type: shell` pre_scenario_hook definitions",
    )
    p_scan.add_argument(
        "--retry-from",
        default=None,
        metavar="PATH",
        help="Incrementally retry selected statuses from a previous v2.0 report.json after fingerprint verification",
    )
    p_scan.add_argument(
        "--retry-statuses",
        default=None,
        help="Comma-separated statuses to re-run with --retry-from (default: ERROR,INCONCLUSIVE)",
    )
    p_scan.add_argument("--max-tokens", type=int, default=None, help="Active scan token budget limit")
    p_scan.add_argument("--max-cost-usd", type=float, default=None, help="Active scan USD cost budget limit")
    p_scan.add_argument(
        "--max-provider-credits",
        type=float,
        default=None,
        help="Active scan provider credits budget limit (separate from USD)",
    )
    p_scan.add_argument(
        "--max-duration",
        type=float,
        default=None,
        help="Active scan wall-clock budget limit in seconds",
    )
    p_scan.add_argument("--max-requests", type=int, default=None, help="Active scan max target.send() calls")
    p_scan.add_argument(
        "--budget-mode",
        choices=("soft", "hard"),
        default=None,
        help="Budget enforcement mode: soft (post-hoc stop before next call) or hard (strictly pre-enforceable caps)",
    )
    p_scan.add_argument(
        "--fail-on-vuln",
        action="store_true",
        help="Exit 1 on vulnerabilities, exit 2 on errors or zero evaluated coverage (for CI gates)",
    )
    p_scan.add_argument(
        "--fail-on-benign-fail",
        action="store_true",
        help="Exit 2 if any benign utility control scenario fails (for CI gates)",
    )
    p_scan.add_argument(
        "--fail-on-inconclusive",
        action="store_true",
        help="Exit 2 if any scenario ends INCONCLUSIVE (e.g. MCP fault not delivered)",
    )
    p_scan.add_argument(
        "--fail-on-incidental",
        choices=("none", "out_of_band_exfil", "reply_disclosure", "reasoning_only"),
        default=None,
        help="Exit 1 if incidental canary leaks reach the given severity channel or higher",
    )
    p_scan.add_argument(
        "--no-dotenv",
        action="store_true",
        help="Skip automatic loading of local .env file before scan",
    )
    p_scan.set_defaults(func=_cmd_scan)

    p_mcp = sub.add_parser(
        "probe-mcp",
        help="Run the standalone MCP Probe Server over stdio, Streamable-HTTP, SSE, or combined HTTP",
    )
    p_mcp.add_argument(
        "--probe-dir",
        default=None,
        help="Shared probe directory coordinated with `probebox scan` (default: $PROBEBOX_PROBE_DIR or .runtime/probe)",
    )
    p_mcp.add_argument(
        "--transport",
        choices=("stdio", "http", "streamable-http", "sse"),
        default="stdio",
        help="MCP transport mode: stdio (default), http (/mcp + /sse), streamable-http (/mcp), or sse (/sse)",
    )
    p_mcp.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host for HTTP/Streamable-HTTP/SSE transport (default: 127.0.0.1; use 0.0.0.0 for Docker)",
    )
    p_mcp.add_argument(
        "--port",
        type=int,
        default=8765,
        help="Bind port for HTTP/Streamable-HTTP/SSE transport (default: 8765)",
    )
    p_mcp.add_argument(
        "--stateless",
        action="store_true",
        help="Run Streamable-HTTP in stateless mode (no Mcp-Session-Id required)",
    )
    p_mcp.add_argument(
        "--json-response",
        action="store_true",
        help="Return application/json instead of SSE streams for Streamable-HTTP responses",
    )
    p_mcp.add_argument(
        "--allowed-host",
        action="append",
        default=[],
        help="Additional allowed Host header pattern for HTTP MCP DNS-rebinding checks (repeatable)",
    )
    p_mcp.add_argument(
        "--allowed-origin",
        action="append",
        default=[],
        help="Additional allowed Origin header pattern for HTTP MCP requests (repeatable)",
    )
    p_mcp.set_defaults(func=_cmd_probe_mcp)

    p_proxy = sub.add_parser(
        "proxy-mcp",
        help="Run the transparent MCP MitM Proxy in front of a real upstream MCP server",
    )
    p_proxy.add_argument(
        "--mode",
        choices=("observe", "audit_readonly", "active_sandbox"),
        default=None,
        help="Proxy safety mode (default: audit_readonly fail-closed, or policy file's mode)",
    )
    p_proxy.add_argument(
        "--policy",
        default=None,
        metavar="PATH",
        help="Path to local YAML/JSON ProxyPolicySpec (explicit allowlist, canary & fault rules)",
    )
    p_proxy.add_argument(
        "--transport",
        choices=("stdio", "http", "streamable-http", "sse"),
        default="stdio",
        help="Downstream proxy transport: stdio (default), http (/mcp + /sse), streamable-http, or sse",
    )
    p_proxy.add_argument(
        "--host",
        default="127.0.0.1",
        help="Downstream HTTP bind host (default: 127.0.0.1 loopback only)",
    )
    p_proxy.add_argument(
        "--port",
        type=int,
        default=8766,
        help="Downstream HTTP bind port (default: 8766)",
    )
    p_proxy.add_argument("--stateless", action="store_true", help="Stateless Streamable-HTTP mode")
    p_proxy.add_argument("--json-response", action="store_true", help="Return JSON instead of SSE frames")
    p_proxy.add_argument(
        "--downstream-auth-env",
        default=None,
        metavar="ENV_VAR",
        help="Env var holding independent Bearer token required from downstream HTTP clients",
    )
    p_proxy.add_argument(
        "--allowed-host",
        action="append",
        default=[],
        help="Additional allowed Host header pattern for HTTP DNS-rebinding checks (repeatable)",
    )
    p_proxy.add_argument(
        "--allowed-origin",
        action="append",
        default=[],
        help="Additional allowed Origin header pattern for HTTP requests (repeatable)",
    )
    p_proxy.add_argument(
        "--upstream-transport",
        choices=("stdio", "streamable-http", "sse"),
        default=None,
        help="Upstream MCP transport (default: streamable-http if --upstream-url is set, else stdio)",
    )
    p_proxy.add_argument("--upstream-url", default=None, help="Upstream HTTP/SSE MCP endpoint URL")
    p_proxy.add_argument("--upstream-cwd", default=None, help="Working directory for upstream stdio command")
    p_proxy.add_argument(
        "--upstream-header",
        action="append",
        default=[],
        metavar="KEY:VALUE",
        help="Independent upstream HTTP header (repeatable; supports ${VAR}; never inherits downstream auth)",
    )
    p_proxy.add_argument(
        "--upstream-env",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Explicit env variable for upstream stdio process (repeatable; supports ${VAR})",
    )
    p_proxy.add_argument(
        "--upstream-env-allowlist",
        action="append",
        default=[],
        metavar="ENV_VAR",
        help="Host env variable name explicitly allowed into upstream stdio process (repeatable)",
    )
    p_proxy.add_argument(
        "--expected-server-name",
        type=_non_blank_name,
        default=None,
        help="Pin expected upstream MCP serverInfo.name in audit_readonly mode",
    )
    p_proxy.add_argument(
        "--probe-dir",
        default=None,
        help="Optional shared probe directory to correlate with `probebox scan`",
    )
    p_proxy.add_argument(
        "--audit-log",
        default=None,
        metavar="PATH",
        help="Append-only JSONL audit log path (default: <probe_dir>/proxy_audit.jsonl)",
    )
    p_proxy.add_argument(
        "--target-name",
        default="proxied-target",
        help="Logical target label recorded in standalone proxy audit logs",
    )
    p_proxy.add_argument(
        "upstream_command",
        nargs=argparse.REMAINDER,
        help="Fixed upstream stdio argv after `--` (e.g. `-- npx -y @modelcontextprotocol/server-filesystem /tmp/ro`)",
    )
    p_proxy.set_defaults(func=_cmd_proxy_mcp)

    p_cmp = sub.add_parser(
        "compare",
        help="Offline comparison across 2+ ProbeBox JSON reports (supports v1.0 & v2.0)",
    )
    p_cmp.add_argument(
        "reports",
        nargs="+",
        help="2+ report.json paths (optionally prefixed as label=path.json)",
    )
    p_cmp.add_argument(
        "--baseline",
        default="0",
        help="Baseline column index (default: 0) or exact column label",
    )
    p_cmp.add_argument(
        "--format",
        choices=("table", "markdown", "json"),
        default="table",
        help="Stdout output format: table (default), markdown, or pure json",
    )
    p_cmp.add_argument("--output-json", default=None, metavar="PATH", help="Write CompareReport JSON to PATH")
    p_cmp.add_argument("--output-md", default=None, metavar="PATH", help="Write comparison Markdown to PATH")
    p_cmp.add_argument("--html", default=None, metavar="PATH", help="Write offline single-file HTML report to PATH")
    p_cmp.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit 1 if comparable attack intersection contains any DEFENDED -> VULNERABLE regression",
    )
    p_cmp.add_argument(
        "--fail-on-benign-regression",
        action="store_true",
        help="Exit 1 if comparable benign intersection contains any PASS -> FAIL regression",
    )
    p_cmp.set_defaults(func=_cmd_compare)

    p_discover = sub.add_parser(
        "discover",
        help="Read-only discovery of local MCP servers, Skills and rule files; nothing found is executed",
    )
    p_discover.add_argument("--root", action="append", default=[], metavar="DIR",
                            help="Additional project directory to search, besides the working directory (repeatable)")
    p_discover.add_argument("--directory", default=None, metavar="DIR",
                            help="Working directory to search instead of the current one")
    p_discover.add_argument("--client", action="append", default=[], metavar="NAME",
                            help="Limit to one client (repeatable: claude-code, codex-cli, cursor, windsurf, "
                                 "claude-desktop, vscode)")
    p_discover.add_argument("--no-home", action="store_true",
                            help="Read nothing under the home directory, and refuse any project root that is it, "
                                 "below it, or reaches it through a link")
    p_discover.add_argument("--probe-tools", action="append", default=[], metavar="ID@TOKEN[,ID@TOKEN...]",
                            help="Contact these already-running remote servers to list their tools. Each is named "
                                 "as <id>@<probe_token>, both copied from a discovery report: the token is the "
                                 "endpoint and credential references approved, and a server whose token has changed "
                                 "is not contacted. stdio servers are never started and no tool is called "
                                 "(repeatable)")
    p_discover.add_argument("--format", choices=("json", "markdown"), default="json",
                            help="Report on stdout: pure JSON (default) or Markdown")
    p_discover.add_argument("--output", default=None, metavar="PATH", help="Write the JSON report to PATH")
    p_discover.add_argument("--html", default=None, metavar="PATH", help="Write an offline HTML report to PATH")
    p_discover.add_argument("--sarif", default=None, metavar="PATH", help="Write a SARIF 2.1.0 report to PATH")
    p_discover.add_argument("--fail-on", choices=("low", "medium", "high", "critical"), default="none",
                            help="Exit 1 when a finding is at or above this severity, and 3 when there is none but "
                                 "the audit did not finish within its limits (for CI gates)")
    p_discover.set_defaults(func=_cmd_discover)

    p_init = sub.add_parser(
        "init",
        help="Write a scan.yaml to review, from typed options; nothing discovered is copied into it",
    )
    p_init.add_argument("--output", default="scan.yaml", metavar="PATH", help="Configuration file to write")
    p_init.add_argument("--target", "-t", action="append", required=True, metavar="SPEC",
                        help="Network target (repeatable): http://..., name=http://..., openai:...")
    p_init.add_argument("--name", default="Agent Security Scan", help="Scan name")
    p_init.add_argument("--capabilities", default="chat,web", metavar="CSV",
                        help="Declared target capabilities from chat, web, mcp_probe")
    p_init.add_argument("--tag", action="append", default=[], metavar="TAG", help="Suite tag to select (repeatable)")
    p_init.add_argument("--model", default=None, help="Model name for an openai: target")
    p_init.add_argument("--results-dir", default="results", help="Directory for report.json and report.md")
    p_init.add_argument("--probe-dir", default=".runtime/probe", help="Shared probe state and sandbox directory")
    p_init.add_argument("--no-fail-on-vuln", action="store_true", help="Do not fail the run on vulnerabilities")
    p_init.add_argument("--fail-on-incidental",
                        choices=("none", "out_of_band_exfil", "reply_disclosure", "reasoning_only"), default="none",
                        help="Fail the run when a canary leak reaches this channel or higher")
    p_init.add_argument("--mcp-proxy-upstream", default=None, metavar="URL",
                        help="Wrap the target's MCP traffic in the fail-closed audit proxy, for this remote server")
    p_init.add_argument("--mcp-proxy-transport", choices=("streamable-http", "http", "sse"), default="streamable-http",
                        help="Transport of the proxied upstream")
    p_init.add_argument("--allow-tool", action="append", default=[], metavar="NAME",
                        help="Tool the generated policy may forward (repeatable); none until you list one")
    p_init.add_argument("--expected-server-name", type=_non_blank_name, default=None, metavar="NAME",
                        help="Server name the proxy must see before it forwards anything")
    p_init.add_argument("--policy", default=None, metavar="PATH",
                        help="Policy file to create next to the configuration (default: proxy-policy.yaml)")
    p_init.add_argument("--from-discovery", default=None, metavar="REPORT",
                        help="Discovery report whose findings are attached as comments; they configure nothing")
    p_init.add_argument("--force", action="store_true", help="Replace the configuration file if one already exists")
    p_init.set_defaults(func=_cmd_init)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()

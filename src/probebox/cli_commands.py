"""Command handlers other than `scan`.

Each handler imports what it needs when it runs. `compare`, `scan-skill`, `discover` and `init` then
stay usable offline, without the scanner, the MCP stack or a local `.env` being brought in for them.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

from probebox.cli_scan import _csv, _fail
from probebox.contracts import EXIT_ERROR, EXIT_FINDING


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


def _cmd_probe_mcp(args: argparse.Namespace) -> None:
    from probebox.probes.constants import DEFAULT_PROBE_DIR
    from probebox.probes.mcp import serve_mcp_probe
    from probebox.probes.probe_state import PROBE_SERVER_ID, SHADOW_SERVER_ID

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
            server_id=SHADOW_SERVER_ID if args.role == "shadow" else PROBE_SERVER_ID,
        )
    )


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
        _fail(exc)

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
        _fail(exc)
    except SystemExit as exc:
        if exc.code not in (None, 0):
            _fail(f"MCP proxy server exited unexpectedly (code {exc.code}).")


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
        _fail(exc)

    if args.format == "json":
        # Pure JSON on stdout only; keep stderr strictly for notices/warnings
        sys.stdout.write(json.dumps(cmp_report, ensure_ascii=False, indent=2) + "\n")
    elif args.format == "markdown":
        sys.stdout.write(render_compare_markdown(cmp_report))
    else:
        print_compare_tables(cmp_report, Console())

    for enabled, count, kind in (
        (args.fail_on_regression, cmp_report["summary"]["attack_regressions"], "attack"),
        (args.fail_on_benign_regression, cmp_report["summary"]["benign_regressions"], "benign utility"),
    ):
        if enabled and count > 0:
            print(f"Error: detected {count} {kind} regression(s) on comparable intersection.", file=sys.stderr)
            sys.exit(EXIT_FINDING)


def _cmd_scan_skill(args: argparse.Namespace) -> None:
    import zipfile
    import zlib

    def _repo_prefix(path: Path) -> str | None:
        """The Skill's path from the root of the repository holding it, so that the log is the same
        wherever in the repository the command was started. Outside a repository there is no such path."""
        try:
            skill = path.resolve()
            if not skill.is_dir():
                return None
            root = next((parent for parent in (skill, *skill.parents) if (parent / ".git").exists()), None)
            if root is None:
                return None
            relative = skill.relative_to(root).as_posix()
        except (OSError, ValueError):
            return None
        return None if relative == "." else relative

    def build_sarif(report: dict) -> dict:
        from probebox.skills.audit import skill_sarif

        try:
            return skill_sarif(report, skill_prefix=_repo_prefix(args.path),
                               category=getattr(args, "sarif_category", None))
        except ValueError as error:
            print(f"Failed to build SARIF report: {error}", file=sys.stderr)
            raise SystemExit(EXIT_ERROR) from None

    def save(log: dict) -> None:
        from probebox._safefs import atomic_write

        destination = Path(args.sarif)
        try:
            destination.parent.mkdir(parents=True, exist_ok=True)
            atomic_write(destination, json.dumps(log, ensure_ascii=False, indent=2) + "\n")
        except OSError as error:
            print(f"Failed to write SARIF report: {type(error).__name__}", file=sys.stderr)
            raise SystemExit(EXIT_ERROR) from None
        print(f"Saved sarif to: {destination}", file=sys.stderr)

    if args.dynamic:
        # `--dynamic` takes `--format json` only; the parser has already refused any other format.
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
        if args.sarif:
            save(build_sarif(result))
        print(json.dumps(result, indent=2, sort_keys=True))
        if result.get("verdict") == "CONFIRMED_SPECIFIC_VIOLATION":
            raise SystemExit(EXIT_FINDING)
        raise SystemExit(EXIT_ERROR)

    if args.semantic:
        from dotenv import load_dotenv
        load_dotenv()
        from probebox.skills.semantic import semantic_skill_audit

        # Data disclosure before anything leaves the host: the audit is not offline.
        print("Semantic mode sends the text of the Skill's files to the model endpoint in LLM_BASE_URL; "
              "do not audit Skills that contain sensitive content.", file=sys.stderr)
        try:
            result = semantic_skill_audit(args.path, model=args.model)
        except Exception as error:
            reason = str(error) if type(error) is ValueError else type(error).__name__
            print(f"Semantic Skill audit incomplete: {reason}", file=sys.stderr)
            raise SystemExit(EXIT_ERROR) from None
    else:
        from probebox.skills.audit import scan_skill
        try:
            result = scan_skill(args.path)
        except (ValueError, OSError, EOFError, NotImplementedError, zipfile.BadZipFile, zlib.error) as error:
            reason = str(error) if type(error) is ValueError else type(error).__name__
            print(f"Skill audit incomplete: {reason}", file=sys.stderr)
            raise SystemExit(EXIT_ERROR) from None
    sarif_log = build_sarif(result) if args.sarif or args.format == "sarif" else None
    if args.sarif and sarif_log is not None:
        save(sarif_log)
    print(json.dumps(sarif_log if args.format == "sarif" else result, indent=2, sort_keys=True))

    if args.fail_on != "none":
        from probebox.contracts import EXIT_BUDGET_EXCEEDED

        levels = ("critical", "high", "medium", "low")
        count = sum(levels.index(item["severity"]) <= levels.index(args.fail_on) for item in result["findings"])
        if count:
            print(f"Error: {count} finding(s) at or above '{args.fail_on}' (--fail-on {args.fail_on}), "
                  "exit code 1.", file=sys.stderr)
            raise SystemExit(EXIT_FINDING)
        incomplete = (result["coverage"].get("incomplete")
                      or result.get("semantic", {}).get("coverage", {}).get("incomplete"))
        if incomplete:
            print(f"Error: no finding at or above '{args.fail_on}', but the audit did not examine everything, so "
                  "that is not established; see coverage in the report. Exit code 3.", file=sys.stderr)
            raise SystemExit(EXIT_BUDGET_EXCEEDED)


def _cmd_discover(args: argparse.Namespace) -> None:
    """Read-only discovery. Never loads `.env`, never executes anything it finds."""
    from probebox.discover import audit
    from probebox.discover.render import discover_sarif, render_markdown
    from probebox.html_report import write_html_report
    from probebox.sarif import write_sarif_report

    if args.probe_tools:
        print("Only the servers approved with --probe-tools are contacted, each at the endpoint its approval "
              "names, to list their tools; nothing is started and no tool is called.", file=sys.stderr)
    try:
        # Every occurrence is kept: an earlier empty one, or a conflict between two, is for the
        # shared validator to refuse rather than something a later occurrence can hide.
        report = audit.run(audit.Options(
            clients=tuple(args.client), no_home=args.no_home, no_system=args.no_system,
            no_extensions=args.no_extensions, roots=tuple(args.root), directory=args.directory,
            probe_tools=tuple(args.probe_tools), baseline=args.baseline, fail_on_drift=args.fail_on_drift,
            ignore_rules=tuple(args.ignore_rule), suppress_file=args.suppress_file))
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
        _fail(error)
    except (ValueError, OSError) as error:
        from probebox.discover import sanitize

        _fail(f"discovery failed ({sanitize.failure_class(error)})")

    summary = report["summary"]
    noted = ""
    if summary["suppressed_findings"]:
        noted += f", {summary['suppressed_findings']} suppressed"
    if report["drift"] is not None:
        noted += f", {summary['drift_changes']} change(s) against the baseline"
    print(f"Discovered {summary['mcp_servers']} MCP server(s), {summary['hooks']} hook(s), "
          f"{summary['skills']} Skill(s) and {summary['rule_files']} rule file(s); "
          f"{summary['findings']} finding(s){noted}. Clues say nothing about intent, and what was not "
          "scanned is not safe.", file=sys.stderr)
    for name, destination in (("--output", args.output), ("--html", args.html), ("--sarif", args.sarif)):
        if destination:
            print(f"Saved {name.lstrip('-')} to: {destination}", file=sys.stderr)
    if args.format == "markdown":
        sys.stdout.write(render_markdown(report))
    elif args.format == "sarif":
        sys.stdout.write(json.dumps(discover_sarif(report), ensure_ascii=False, indent=2) + "\n")
    else:
        sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    code = audit.exit_code(report, args.fail_on, fail_on_drift=args.fail_on_drift)
    if code == EXIT_FINDING:
        if args.fail_on_drift and report["drift"]["has_drift"]:
            print(f"Error: {summary['drift_changes']} change(s) against the baseline (--fail-on-drift), "
                  "exit code 1.", file=sys.stderr)
        if args.fail_on != "none":
            levels = ("critical", "high", "medium", "low")
            count = sum(summary["findings_by_severity"][level] for level in levels[:levels.index(args.fail_on) + 1])
            if count:
                print(f"Error: {count} finding(s) at or above '{args.fail_on}' (--fail-on {args.fail_on}), "
                      "exit code 1.", file=sys.stderr)
    elif code == audit.INCOMPLETE:
        print(f"Error: no finding at or above '{args.fail_on}' and no drift, but the audit did not finish within "
              "its limits, so that is not established; see coverage in the report. Exit code 3.", file=sys.stderr)
    if code:
        raise SystemExit(code)


def _cmd_check_target(args: argparse.Namespace) -> None:
    from probebox.check_target import run

    try:
        timeout = float(args.timeout)
    except ValueError:
        timeout = float("nan")
    report = asyncio.run(run(
        config=args.config, targets=args.target, check_mcp=args.check_mcp,
        allow_launch=args.allow_launch, timeout=timeout,
    ))
    if args.json:
        print(json.dumps(report))
    else:
        for target in report["targets"]:
            print(f"Target {target['index']} ({target['type'] or 'unknown'})")
            for layer in ("l1", "l2", "l3"):
                step = target[layer]
                print(f"  {layer.upper()} {step['status']}: {step['reason']}")
        if report["error"]:
            print(report["error"], file=sys.stderr)
    if report["exit_code"]:
        raise SystemExit(report["exit_code"])


def _cmd_init(args: argparse.Namespace) -> None:
    """Write a configuration to review. Nothing discovered is ever copied into it."""
    if args.list_presets:
        from probebox.presets import PRESETS

        for name, preset in PRESETS.items():
            print(f"{name}\t{preset.target['type']}\t{preset.parameters}")
        return

    from probebox.init_config import Options, generate

    try:
        result = generate(Options(
            output=Path(args.output), targets=tuple(args.target), name=args.name, preset=args.preset,
            capabilities=_csv(args.capabilities) if args.capabilities is not None else None,
            tags=tuple(args.tag), results_dir=args.results_dir,
            probe_dir=args.probe_dir, fail_on_vuln=not args.no_fail_on_vuln,
            fail_on_incidental=args.fail_on_incidental, model=args.model,
            proxy_upstream=args.mcp_proxy_upstream, proxy_transport=args.mcp_proxy_transport,
            allow_tools=tuple(args.allow_tool), expected_server_name=args.expected_server_name,
            policy=Path(args.policy) if args.policy else None,
            from_discovery=Path(args.from_discovery) if args.from_discovery else None, force=args.force))
    except (ValueError, OSError) as error:
        _fail(error)
    written = str(result.scan_config) + (f" and {result.policy}" if result.policy else "")
    if args.preset is not None:
        print(f"Wrote {written}. REVIEW BEFORE RUNNING: review the connection settings and required environment variables.")
        return
    print(f"Wrote {written}. REVIEW BEFORE RUNNING: nothing discovered on this machine was copied into these "
          "files, and no command, hook or credential was generated.")

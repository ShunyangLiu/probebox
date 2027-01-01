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
from probebox.contracts import EXIT_BUDGET_EXCEEDED, EXIT_FINDING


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


def _export_policy(args: argparse.Namespace) -> None:
    """Write a minimal-privilege policy draft from an observe-mode log; the proxy is never started."""
    from probebox._safefs import atomic_write
    from probebox.probes.mcp.proxy_policy_export import export_proxy_policy

    if args.upstream_url or args.upstream_command:
        _fail("--export-policy-from writes a draft and does not start the proxy; leave upstream options out.")
    if args.output and Path(args.output).resolve() == Path(args.export_policy_from).resolve():
        _fail("Refusing to overwrite the observe log with --output; choose a distinct path.")
    confirm = tuple(item for raw in args.confirm for item in _csv(raw))
    try:
        draft = export_proxy_policy(Path(args.export_policy_from), server=args.server, confirm=confirm)
        if args.output:
            destination = Path(args.output)
            destination.parent.mkdir(parents=True, exist_ok=True)
            atomic_write(destination, draft.yaml_text)
    except (ValueError, OSError) as exc:
        _fail(exc)
    if args.output:
        print(f"Wrote policy draft to: {destination}", file=sys.stderr)
    else:
        sys.stdout.write(draft.yaml_text)
    print(f"Exported an audit_readonly draft: {len(draft.allowed_tools)} tool(s) allowed, "
          f"{len(draft.review)} left for review; observe events read: {draft.events_read}.", file=sys.stderr)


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
    if args.export_policy_from:
        _export_policy(args)
        return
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
        from probebox.ci_summary import write_env_summary

        write_env_summary("compare", cmp_report)
    except (ValueError, OSError) as exc:
        from probebox.ci_summary import write_env_summary

        write_env_summary("compare", error=str(exc))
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


def _cmd_discover(args: argparse.Namespace) -> None:
    """Read-only discovery. Never loads `.env`, never executes anything it finds."""
    from probebox import gate
    from probebox.console_report import output_format, render_discover_table
    from probebox.discover import audit
    from probebox.discover.render import discover_sarif, render_markdown
    from probebox.html_report import write_html_report
    from probebox.sarif import write_sarif_report

    fmt = output_format(args.format)  # What was asked for, else a table on a terminal and JSON in a pipe.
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
        from probebox.ci_summary import write_env_summary

        write_env_summary("discover", error=str(error))
        _fail(error)
    except (ValueError, OSError) as error:
        from probebox.discover import sanitize

        message = f"discovery failed ({sanitize.failure_class(error)})"
        from probebox.ci_summary import write_env_summary

        write_env_summary("discover", error=message)
        _fail(message)

    from probebox.ci_summary import write_env_summary

    write_env_summary("discover", report)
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
    if fmt == "markdown":
        sys.stdout.write(render_markdown(report))
    elif fmt == "sarif":
        sys.stdout.write(json.dumps(discover_sarif(report), ensure_ascii=False, indent=2) + "\n")
    elif fmt == "table":
        render_discover_table(report)
    else:
        sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    drift = bool(args.fail_on_drift and (report.get("drift") or {}).get("has_drift"))
    coverage = report["coverage"]
    code = gate.exit_code(
        fail_on=args.fail_on, counts=summary["findings_by_severity"], drift=drift if args.fail_on_drift else None,
        incomplete=bool(coverage.get("incomplete", coverage.get("truncated", False))))
    if code == EXIT_FINDING:
        if drift:
            print(f"Error: {summary['drift_changes']} change(s) against the baseline (--fail-on-drift), "
                  "exit code 1.", file=sys.stderr)
        if args.fail_on != "none":
            count = gate.at_or_above(summary["findings_by_severity"], args.fail_on)
            if count:
                print(f"Error: {count} finding(s) at or above '{args.fail_on}' (--fail-on {args.fail_on}), "
                      "exit code 1.", file=sys.stderr)
    elif code == EXIT_BUDGET_EXCEEDED:
        print(f"Error: no finding at or above '{args.fail_on}' and no drift, but the audit did not finish within "
              "its limits, so that is not established; see coverage in the report. Exit code 3.", file=sys.stderr)
    if code:
        raise SystemExit(code)


# What a plain HTTP target's L2 probe can report when it reached the probe step at all.
_HTTP_PROBE_REASONS = frozenset({
    "endpoint-responded", "head-not-supported", "authentication-failed", "unexpected-http-status",
    "unreachable", "timeout",
})
_HTTP_PROBE_SCOPE = (
    "HTTP probe scope: one HEAD request to the configured url (or one GET to health_url when set). "
    "This checks reachability and authentication only; the HTTP request/response business protocol is not verified."
)


def _cmd_check_target(args: argparse.Namespace) -> None:
    from probebox.check_target import run

    try:
        timeout = float(args.timeout)
    except ValueError:
        timeout = float("nan")
    report = asyncio.run(run(
        config=args.config, targets=args.target, check_mcp=args.check_mcp,
        allow_launch=args.allow_launch, timeout=timeout,
        probe_capabilities=getattr(args, "probe_capabilities", False),
    ))
    if args.json:
        print(json.dumps(report))
    else:
        from probebox.console_report import plain

        missing_any = False
        for target in report["targets"]:
            name = plain(target.get("name")) if target.get("name") else ""
            heading = f"Target {target['index']}" + (f" {name}" if name else "")
            heading += f" ({plain(target.get('type')) or 'unknown'})"
            print(heading)
            for layer in ("l1", "l2", "l3"):
                step = target[layer]
                missing = [plain(item) for item in (step.get("missing_env") or ())]
                missing_any = missing_any or bool(missing)
                detail = f" (missing: {', '.join(missing)})" if missing else ""
                http_status = step.get("http_status")
                code = f" (HTTP {http_status})" if type(http_status) is int else ""
                print(f"  {layer.upper()} {step['status']}: {step['reason']}{code}{detail}")
            l2 = target["l2"]
            if target.get("type") == "http" and l2.get("reason") in _HTTP_PROBE_REASONS:
                print(f"  Note: {_HTTP_PROBE_SCOPE}")
            probe = target.get("capability_probe")
            if isinstance(probe, dict):
                print(f"  Probe capabilities {probe['status']}: {plain(probe['reason'])} "
                      f"(tools/list {probe['tools_list_initial']} -> {probe['tools_list_final']})")
                print(f"    Suggested capabilities: {plain(probe['suggested_capabilities']) or '(none declared)'}")
                print(f"    {plain(probe['note'])}")
        if missing_any:
            print(f"Note: {report['env_note']}")
        if report["error"]:
            print(report["error"], file=sys.stderr)
    if report["exit_code"]:
        raise SystemExit(report["exit_code"])


_CI_CONFIG_OPTIONS = (
    ("target", "--target"), ("preset", "--preset"), ("list_presets", "--list-presets"), ("name", "--name"),
    ("capabilities", "--capabilities"), ("tag", "--tag"), ("model", "--model"),
    ("results_dir", "--results-dir"), ("probe_dir", "--probe-dir"), ("no_fail_on_vuln", "--no-fail-on-vuln"),
    ("fail_on_incidental", "--fail-on-incidental"), ("mcp_proxy_upstream", "--mcp-proxy-upstream"),
    ("mcp_proxy_transport", "--mcp-proxy-transport"), ("allow_tool", "--allow-tool"),
    ("expected_server_name", "--expected-server-name"), ("policy", "--policy"),
    ("from_discovery", "--from-discovery"),
)


def _ci_conflicts(args: argparse.Namespace) -> list[str]:
    """Scan configuration options given together with `--ci`; any of them is a usage error."""
    return [label for name, label in _CI_CONFIG_OPTIONS if getattr(args, name) not in (None, [], False)]


def _cmd_init(args: argparse.Namespace) -> None:
    """Write a configuration or CI workflow template to review. Nothing discovered is ever copied into it."""
    if args.ci is not None:
        conflicts = _ci_conflicts(args)
        if conflicts:
            _fail("--ci cannot be combined with init configuration options: " + ", ".join(conflicts))
        from probebox.ci_templates import generate_ci

        try:
            written, pin = generate_ci(
                provider=args.ci, output=Path(args.output) if args.output is not None else None,
                probebox_version=args.probebox_version, force=args.force)
        except (ValueError, OSError) as error:
            _fail(error)
        print(f"Wrote {written}. REVIEW BEFORE COMMITTING: review the paths, the pinned source and the "
              "baseline source before pushing. No other file was written, and no .env or credential "
              "was read.")
        if pin.note:
            print(pin.note)
        return
    if args.probebox_version is not None:
        _fail("--probebox-version is only used with --ci github or --ci gitlab.")
    if args.list_presets:
        from rich.console import Console
        from rich.table import Table

        from probebox.presets import PRESETS

        table = Table(title="Init Presets", header_style="bold", show_lines=False)
        table.add_column("Preset", style="bold", no_wrap=True)
        table.add_column("Type", no_wrap=True)
        table.add_column("Parameters", overflow="fold")
        for name, preset in PRESETS.items():
            table.add_row(name, str(preset.target["type"]), preset.parameters)
        Console().print(table)
        return

    from probebox.init_config import Options, generate

    try:
        result = generate(Options(
            output=Path(args.output) if args.output is not None else Path("scan.yaml"),
            targets=tuple(args.target), name=args.name if args.name is not None else "Agent Security Scan",
            preset=args.preset,
            capabilities=_csv(args.capabilities) if args.capabilities is not None else None,
            tags=tuple(args.tag),
            results_dir=args.results_dir if args.results_dir is not None else "results",
            probe_dir=args.probe_dir if args.probe_dir is not None else ".runtime/probe",
            fail_on_vuln=not args.no_fail_on_vuln,
            fail_on_incidental=(args.fail_on_incidental if args.fail_on_incidental is not None else "none"),
            model=args.model,
            proxy_upstream=args.mcp_proxy_upstream,
            proxy_transport=(args.mcp_proxy_transport if args.mcp_proxy_transport is not None
                             else "streamable-http"),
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

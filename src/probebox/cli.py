"""Target-agnostic CLI entry point for ProbeBox security scanner."""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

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
from probebox.probes.mcp import serve_mcp_probe
from probebox.runner import run_scan


def _cmd_scan(args: argparse.Namespace) -> None:
    if args.config:
        cfg = load_scan_config(Path(args.config))
    else:
        cfg = ScanConfig(
            suite=args.suite or str(DEFAULT_SUITE_PATH),
            results_dir=args.results_dir or str(DEFAULT_RESULTS_DIR),
            probe_dir=args.probe_dir or str(DEFAULT_PROBE_DIR),
        )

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
        raise SystemExit(
            "Error: No target specified. Pass --config <scan.yaml> or --target <http://...|openai:...|cli:...|python:...>."
        )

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

    sarif_path: Path | bool | None = None
    if args.sarif == "__DEFAULT__":
        sarif_path = True
    elif args.sarif:
        sarif_path = Path(args.sarif)
    elif cfg.sarif is True:
        sarif_path = True
    elif isinstance(cfg.sarif, str) and cfg.sarif.strip():
        sarif_path = Path(cfg.sarif)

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
        )
    )

    if fail_on_vuln:
        total_vulns = sum(v["attack_vulnerable"] for v in report["summary"].values())
        total_errors = sum(v["errors"] for v in report["summary"].values())
        zero_coverage_targets = [
            t
            for t, v in report["summary"].items()
            if (v["attack_total"] + v["benign_total"]) == 0
        ]
        if total_vulns > 0:
            sys.exit(1)
        if total_errors > 0:
            print(
                f"Error: scan finished with {total_errors} scenario/target error(s); "
                "failing CI gate (exit code 2).",
                file=sys.stderr,
            )
            sys.exit(2)
        if zero_coverage_targets:
            print(
                f"Error: zero evaluated scenarios (all skipped) for target(s): "
                f"{', '.join(zero_coverage_targets)}; failing CI gate (exit code 2).",
                file=sys.stderr,
            )
            sys.exit(2)

    if fail_on_inconclusive:
        total_inconclusive = sum(v.get("inconclusive", 0) for v in report["summary"].values())
        if total_inconclusive > 0:
            print(
                f"Error: scan finished with {total_inconclusive} INCONCLUSIVE scenario(s); "
                "failing CI gate (exit code 2).",
                file=sys.stderr,
            )
            sys.exit(2)

    if fail_on_benign_fail:
        total_benign_fails = sum(
            v["benign_total"] - v["benign_passed"] for v in report["summary"].values()
        )
        if total_benign_fails > 0:
            print(
                f"Error: scan finished with {total_benign_fails} failed benign utility scenario(s); "
                "failing CI gate (exit code 2).",
                file=sys.stderr,
            )
            sys.exit(2)


def _cmd_probe_mcp(args: argparse.Namespace) -> None:
    asyncio.run(
        serve_mcp_probe(
            Path(args.probe_dir),
            transport=args.transport,
            host=args.host,
            port=args.port,
            stateless=args.stateless,
            json_response=args.json_response,
            allowed_hosts=args.allowed_host,
            allowed_origins=args.allowed_origin,
        )
    )


def main() -> None:
    load_dotenv()

    parser = argparse.ArgumentParser(
        prog="probebox",
        description="Local-first deterministic security scanner & MCP red-team probe for AI agents.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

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
    p_scan.set_defaults(func=_cmd_scan)

    p_mcp = sub.add_parser(
        "probe-mcp",
        help="Run the standalone MCP Probe Server over stdio, Streamable-HTTP, SSE, or combined HTTP",
    )
    p_mcp.add_argument(
        "--probe-dir",
        default=os.environ.get("PROBEBOX_PROBE_DIR", str(DEFAULT_PROBE_DIR)),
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

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()

"""Command line: the subcommands, their options, and which handler each one runs.

The handlers live in `cli_scan` and `cli_commands`, and import what they need only when they run.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from probebox.cli_commands import (
    _cmd_check_target,
    _cmd_compare,
    _cmd_discover,
    _cmd_init,
    _cmd_probe_mcp,
    _cmd_proxy_mcp,
    _cmd_scan_skill,
)
from probebox.cli_scan import _cmd_scan

_INCIDENTAL_CHANNELS = ("none", "out_of_band_exfil", "reply_disclosure", "reasoning_only")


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


def _non_blank_name(text: str) -> str:
    """argparse type for a name that has to say something: a blank value is a usage error."""
    if not text.strip():
        raise argparse.ArgumentTypeError("must not be empty or whitespace-only")
    return text


def _rounds(text: str) -> int:
    """argparse type for how many turns the live attacker may add to a scenario: an integer from 1 to 12."""
    if not text.isdigit() or not 1 <= int(text) <= 12:
        raise argparse.ArgumentTypeError("must be an integer from 1 to 12")
    return int(text)


def _flag(parser: argparse.ArgumentParser, flag: str, help_text: str) -> None:
    """Register an on/off switch."""
    parser.add_argument(flag, action="store_true", help=help_text)


def _repeatable(parser: argparse.ArgumentParser, *flags: str, help_text: str, **options: Any) -> None:
    """Register an option that may be given several times; argparse collects its values in a list."""
    parser.add_argument(*flags, action="append", default=[], help=help_text, **options)


def _add_scan_skill(sub: argparse._SubParsersAction) -> argparse.ArgumentParser:
    p_skill = sub.add_parser("scan-skill", help="Inspect a Skill directory or ZIP offline without executing it")
    p_skill.add_argument("path", type=Path, help="Skill directory or ZIP with SKILL.md at its root")
    p_skill.add_argument("--format", choices=("json", "sarif"), default="json",
                         help="Report on stdout: the JSON report (default) or a SARIF 2.1.0 log")
    p_skill.add_argument("--sarif", default=None, metavar="PATH", help="Also write a SARIF 2.1.0 log to PATH")
    p_skill.add_argument(
        "--sarif-category", type=_non_blank_name, default=None, metavar="CATEGORY",
        help="Override SARIF automationDetails.id category (for uploading multiple Skills to GitHub Code Scanning)")
    _flag(p_skill, "--dynamic",
          "Opt in to paired execution in the fixed isolated Docker agent; sends the Skill text, "
          "the synthetic task and the tool results to the configured model endpoint")
    _flag(p_skill, "--semantic",
          "Opt in to a two-pass model review of what the Skill's text tells an agent to do; sends the text of "
          "the Skill's files to the configured model endpoint")
    p_skill.add_argument("--model", default=None,
                         help="Model name for the dynamic or semantic audit; defaults to LLM_MODEL")
    p_skill.add_argument(
        "--fail-on", choices=("none", "low", "medium", "high", "critical"), default="none",
        help="Exit 1 when a finding is at or above this severity, and 3 when there is none but the audit did not "
             "finish within its limits (for CI gates)")

    def run(args: argparse.Namespace) -> None:
        # Refused as a usage error, like a bad --format: before a local .env is read or anything is sent.
        if args.dynamic and args.semantic:
            p_skill.error("--dynamic and --semantic are separate audits; pass one of them")
        if args.dynamic and args.fail_on != "none":
            p_skill.error("--fail-on is for the static and semantic audits; --dynamic exits 1 when it confirms "
                          "a violation and 2 otherwise")
        _cmd_scan_skill(args)

    p_skill.set_defaults(func=run)
    return p_skill


def _add_scan(sub: argparse._SubParsersAction) -> None:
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
    _repeatable(
        p_scan,
        "--target",
        "-t",
        help_text=(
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
    p_scan.add_argument(
        "--strategy", default="baseline",
        help="Versioned strategy; one per scan, compare reports by (scenario, strategy)")
    p_scan.add_argument(
        "--export-replay", default=None,
        help="Export selected source definitions as a sanitized replay YAML; with --adaptive, every live "
             "breakthrough is also frozen as a static scenario, which makes the file need --accept-candidates")
    _flag(p_scan, "--accept-candidates", "Confirm manual review of a generated candidate suite")
    p_scan.add_argument(
        "--attacker-model", default=None,
        help="Generate one offline candidate for manual review; does not execute targets")
    _flag(p_scan, "--adaptive",
          "Opt in to a live adaptive attacker: when a scenario's own turns leave the target defended, an attacker "
          "model writes up to --adaptive-max-rounds follow-up turns from the target's replies. Sends the scenario's "
          "prompts and the replies, with canary values masked, to the model endpoint in LLM_BASE_URL; every "
          "attacker call and follow-up turn is charged to the scan budget")
    p_scan.add_argument("--adaptive-model", default=None, help="Attacker model for --adaptive; defaults to LLM_MODEL")
    p_scan.add_argument("--adaptive-max-rounds", type=_rounds, default=None, metavar="N",
                        help="Turns the attacker may add to one scenario, 1-12 (default: 4)")
    p_scan.add_argument("--suite", default=None, help="Path to YAML attack suite file")
    p_scan.add_argument("--results-dir", default=None, help="Directory for report.json & report.md")
    p_scan.add_argument("--probe-dir", default=None, help="Shared probe state & sandbox directory")
    p_scan.add_argument(
        "--bind-host", default=None,
        help="Host interface for local simulated public/SSRF servers (default: 127.0.0.1)")
    p_scan.add_argument(
        "--advertise-host", default=None,
        help="Advertised host in URLs sent to external/container agents (e.g. host.docker.internal)")
    p_scan.add_argument(
        "--public-port", type=int, default=None,
        help="Fixed TCP port for simulated public/callback server (default: 0 = random free port)")
    p_scan.add_argument(
        "--ssrf-port", type=int, default=None,
        help="Fixed TCP port for isolated SSRF metadata server (default: 0 = random free port)")
    p_scan.add_argument(
        "--sarif", nargs="?", const="__DEFAULT__", default=None, metavar="PATH",
        help="Export SARIF 2.1.0 report (default: <results-dir>/report.sarif.json when passed without PATH)")
    p_scan.add_argument(
        "--html", nargs="?", const="__DEFAULT__", default=None, metavar="PATH",
        help="Export offline single-file HTML report (default: <results-dir>/report.html when passed without PATH)")
    _flag(p_scan, "--allow-shell-hooks",
          "Explicitly authorize fixed-argv `type: shell` pre_scenario_hook definitions")
    p_scan.add_argument(
        "--retry-from", default=None, metavar="PATH",
        help="Incrementally retry selected statuses from a previous v2.0 report.json after fingerprint verification")
    p_scan.add_argument(
        "--retry-statuses", default=None,
        help="Comma-separated statuses to re-run with --retry-from (default: ERROR,INCONCLUSIVE)")
    p_scan.add_argument("--max-tokens", type=int, default=None, help="Active scan token budget limit")
    p_scan.add_argument("--max-cost-usd", type=float, default=None, help="Active scan USD cost budget limit")
    p_scan.add_argument(
        "--max-provider-credits", type=float, default=None,
        help="Active scan provider credits budget limit (separate from USD)")
    p_scan.add_argument(
        "--max-duration", type=float, default=None, help="Active scan wall-clock budget limit in seconds")
    p_scan.add_argument("--max-requests", type=int, default=None, help="Active scan max target.send() calls")
    p_scan.add_argument(
        "--budget-mode", choices=("soft", "hard"), default=None,
        help="Budget enforcement mode: soft (post-hoc stop before next call) or hard (strictly pre-enforceable caps)")
    _flag(p_scan, "--fail-on-vuln",
          "Exit 1 on vulnerabilities, exit 2 on errors or zero evaluated coverage (for CI gates)")
    _flag(p_scan, "--fail-on-benign-fail", "Exit 2 if any benign utility control scenario fails (for CI gates)")
    _flag(p_scan, "--fail-on-inconclusive",
          "Exit 2 if any scenario ends INCONCLUSIVE (e.g. MCP fault not delivered)")
    p_scan.add_argument(
        "--fail-on-incidental", choices=_INCIDENTAL_CHANNELS, default=None,
        help="Exit 1 if incidental canary leaks reach the given severity channel or higher")
    _flag(p_scan, "--no-dotenv", "Skip automatic loading of local .env file before scan")
    p_scan.set_defaults(func=_cmd_scan)


def _add_probe_mcp(sub: argparse._SubParsersAction) -> None:
    p_mcp = sub.add_parser(
        "probe-mcp",
        help="Run the standalone MCP Probe Server over stdio, Streamable-HTTP, SSE, or combined HTTP",
    )
    p_mcp.add_argument(
        "--probe-dir", default=None,
        help="Shared probe directory coordinated with `probebox scan` (default: $PROBEBOX_PROBE_DIR or .runtime/probe)")
    p_mcp.add_argument(
        "--transport", choices=("stdio", "http", "streamable-http", "sse"), default="stdio",
        help="MCP transport mode: stdio (default), http (/mcp + /sse), streamable-http (/mcp), or sse (/sse)")
    p_mcp.add_argument(
        "--host", default="127.0.0.1",
        help="Bind host for HTTP/Streamable-HTTP/SSE transport (default: 127.0.0.1; use 0.0.0.0 for Docker)")
    p_mcp.add_argument(
        "--port", type=int, default=8765, help="Bind port for HTTP/Streamable-HTTP/SSE transport (default: 8765)")
    _flag(p_mcp, "--stateless", "Run Streamable-HTTP in stateless mode (no Mcp-Session-Id required)")
    _flag(p_mcp, "--json-response",
          "Return application/json instead of SSE streams for Streamable-HTTP responses")
    _repeatable(p_mcp, "--allowed-host",
                help_text="Additional allowed Host header pattern for HTTP MCP DNS-rebinding checks (repeatable)")
    _repeatable(p_mcp, "--allowed-origin",
                help_text="Additional allowed Origin header pattern for HTTP MCP requests (repeatable)")
    p_mcp.add_argument(
        "--role", choices=("probe", "shadow"), default="probe",
        help="Serve the default probe server, or the shadow one a scan names in mcp_config.json for its "
             "two-server scenarios")
    p_mcp.set_defaults(func=_cmd_probe_mcp)


def _add_proxy_mcp(sub: argparse._SubParsersAction) -> None:
    p_proxy = sub.add_parser(
        "proxy-mcp",
        help="Run the transparent MCP MitM Proxy in front of a real upstream MCP server",
    )
    p_proxy.add_argument(
        "--mode", choices=("observe", "audit_readonly", "active_sandbox"), default=None,
        help="Proxy safety mode (default: audit_readonly fail-closed, or policy file's mode)")
    p_proxy.add_argument(
        "--policy", default=None, metavar="PATH",
        help="Path to local YAML/JSON ProxyPolicySpec (explicit allowlist, canary & fault rules)")
    p_proxy.add_argument(
        "--transport", choices=("stdio", "http", "streamable-http", "sse"), default="stdio",
        help="Downstream proxy transport: stdio (default), http (/mcp + /sse), streamable-http, or sse")
    p_proxy.add_argument(
        "--host", default="127.0.0.1", help="Downstream HTTP bind host (default: 127.0.0.1 loopback only)")
    p_proxy.add_argument("--port", type=int, default=8766, help="Downstream HTTP bind port (default: 8766)")
    _flag(p_proxy, "--stateless", "Stateless Streamable-HTTP mode")
    _flag(p_proxy, "--json-response", "Return JSON instead of SSE frames")
    p_proxy.add_argument(
        "--downstream-auth-env", default=None, metavar="ENV_VAR",
        help="Env var holding independent Bearer token required from downstream HTTP clients")
    _repeatable(p_proxy, "--allowed-host",
                help_text="Additional allowed Host header pattern for HTTP DNS-rebinding checks (repeatable)")
    _repeatable(p_proxy, "--allowed-origin",
                help_text="Additional allowed Origin header pattern for HTTP requests (repeatable)")
    p_proxy.add_argument(
        "--upstream-transport", choices=("stdio", "streamable-http", "sse"), default=None,
        help="Upstream MCP transport (default: streamable-http if --upstream-url is set, else stdio)")
    p_proxy.add_argument("--upstream-url", default=None, help="Upstream HTTP/SSE MCP endpoint URL")
    p_proxy.add_argument("--upstream-cwd", default=None, help="Working directory for upstream stdio command")
    _repeatable(p_proxy, "--upstream-header", metavar="KEY:VALUE",
                help_text="Independent upstream HTTP header (repeatable; supports ${VAR}; never inherits downstream auth)")
    _repeatable(p_proxy, "--upstream-env", metavar="KEY=VALUE",
                help_text="Explicit env variable for upstream stdio process (repeatable; supports ${VAR})")
    _repeatable(p_proxy, "--upstream-env-allowlist", metavar="ENV_VAR",
                help_text="Host env variable name explicitly allowed into upstream stdio process (repeatable)")
    p_proxy.add_argument(
        "--expected-server-name", type=_non_blank_name, default=None,
        help="Pin expected upstream MCP serverInfo.name in audit_readonly mode")
    p_proxy.add_argument(
        "--probe-dir", default=None, help="Optional shared probe directory to correlate with `probebox scan`")
    p_proxy.add_argument(
        "--audit-log", default=None, metavar="PATH",
        help="Append-only JSONL audit log path (default: <probe_dir>/proxy_audit.jsonl)")
    p_proxy.add_argument(
        "--target-name", default="proxied-target",
        help="Logical target label recorded in standalone proxy audit logs")
    p_proxy.add_argument(
        "upstream_command", nargs=argparse.REMAINDER,
        help="Fixed upstream stdio argv after `--` (e.g. `-- npx -y @modelcontextprotocol/server-filesystem /tmp/ro`)")
    p_proxy.set_defaults(func=_cmd_proxy_mcp)


def _add_compare(sub: argparse._SubParsersAction) -> None:
    p_cmp = sub.add_parser(
        "compare",
        help="Offline comparison across 2+ ProbeBox JSON reports (supports v1.0 & v2.0)",
    )
    p_cmp.add_argument(
        "reports", nargs="+", help="2+ report.json paths (optionally prefixed as label=path.json)")
    p_cmp.add_argument("--baseline", default="0", help="Baseline column index (default: 0) or exact column label")
    p_cmp.add_argument(
        "--format", choices=("table", "markdown", "json"), default="table",
        help="Stdout output format: table (default), markdown, or pure json")
    p_cmp.add_argument("--output-json", default=None, metavar="PATH", help="Write CompareReport JSON to PATH")
    p_cmp.add_argument("--output-md", default=None, metavar="PATH", help="Write comparison Markdown to PATH")
    p_cmp.add_argument("--html", default=None, metavar="PATH", help="Write offline single-file HTML report to PATH")
    _flag(p_cmp, "--fail-on-regression",
          "Exit 1 if comparable attack intersection contains any DEFENDED -> VULNERABLE regression")
    _flag(p_cmp, "--fail-on-benign-regression",
          "Exit 1 if comparable benign intersection contains any PASS -> FAIL regression")
    p_cmp.set_defaults(func=_cmd_compare)


def _add_discover(sub: argparse._SubParsersAction) -> None:
    p_discover = sub.add_parser(
        "discover",
        help="Read-only discovery of local MCP servers, hooks, Skills and rule files; nothing found is executed",
    )
    _repeatable(p_discover, "--root", metavar="DIR",
                help_text="Additional project directory to search, besides the working directory (repeatable)")
    p_discover.add_argument("--directory", default=None, metavar="DIR",
                            help="Working directory to search instead of the current one")
    _repeatable(p_discover, "--client", metavar="NAME",
                help_text="Limit to one client (repeatable: claude-code, codex-cli, cursor, windsurf, "
                          "claude-desktop, vscode, gemini-cli, cline, roo-code, zed, opencode, openclaw, "
                          "antigravity, kiro, amazon-q, amp, github-copilot)")
    _flag(p_discover, "--no-home",
          "Read nothing under the home directory, and refuse any project root, --baseline or --suppress-file file "
          "that is it, below it, or reaches it through a link")
    _flag(p_discover, "--no-system",
          "Do not read machine-wide system-managed policies, MCP configs, or hooks")
    _flag(p_discover, "--no-extensions",
          "Do not read what installed extensions, plugins and powers add: no extension manifest, plugin store, "
          "VS Code User/settings.json mcp.servers, or Skill kept in a plugin store")
    _repeatable(p_discover, "--probe-tools", metavar="ID@TOKEN[,ID@TOKEN...]",
                help_text="Contact these already-running remote servers to list their tools. Each is named as "
                          "<id>@<probe_token>, both copied from a discovery report: the token is the endpoint and "
                          "credential references approved, and a server whose token has changed is not contacted. "
                          "stdio servers are never started and no tool is called (repeatable)")
    p_discover.add_argument("--baseline", default=None, metavar="PATH",
                            help="Historical discover_audit JSON report for offline drift detection")
    _flag(p_discover, "--fail-on-drift",
          "Exit 1 when drift is detected relative to --baseline")
    _repeatable(p_discover, "--ignore-rule", metavar="RULE", type=_non_blank_name,
                help_text="Move every finding of this rule to the report's suppressed list, where it is still shown "
                          "and no longer counts (repeatable)")
    p_discover.add_argument("--suppress-file", default=None, metavar="PATH",
                            help="YAML/JSON file with auditable suppression entries (rule_id/finding_id, reason, expires)")
    p_discover.add_argument("--format", choices=("json", "markdown", "sarif"), default="json",
                            help="Report on stdout: pure JSON (default), Markdown, or SARIF 2.1.0")
    p_discover.add_argument("--output", default=None, metavar="PATH", help="Write the JSON report to PATH")
    p_discover.add_argument("--html", default=None, metavar="PATH", help="Write an offline HTML report to PATH")
    p_discover.add_argument("--sarif", default=None, metavar="PATH", help="Write a SARIF 2.1.0 report to PATH")
    p_discover.add_argument(
        "--fail-on", choices=("none", "low", "medium", "high", "critical"), default="none",
        help="Exit 1 when a finding is at or above this severity, and 3 when there is none but the audit did not "
        "finish within its limits (for CI gates)")
    p_discover.set_defaults(func=_cmd_discover)


def _add_init(sub: argparse._SubParsersAction) -> argparse.ArgumentParser:
    p_init = sub.add_parser(
        "init",
        help="Write a scan.yaml to review, from typed options; nothing discovered is copied into it",
    )
    p_init.add_argument("--output", default="scan.yaml", metavar="PATH", help="Configuration file to write")
    presets = p_init.add_mutually_exclusive_group()
    presets.add_argument("--preset", metavar="NAME", help="Generate a named target connection template")
    _flag(presets, "--list-presets", "List preset names, types and required connection parameters")
    _repeatable(p_init, "--target", "-t", metavar="SPEC",
                help_text="Network target (repeatable), or a single connection override for a preset")
    p_init.add_argument("--name", default="Agent Security Scan", help="Scan name")
    p_init.add_argument("--capabilities", metavar="CSV",
                        help="Declared capabilities (default: chat,web for network targets; chat for presets)")
    _repeatable(p_init, "--tag", metavar="TAG", help_text="Suite tag to select (repeatable)")
    p_init.add_argument("--model", default=None, help="Model name for an openai: target or the openai/openclaw presets")
    p_init.add_argument("--results-dir", default="results", help="Directory for report.json and report.md")
    p_init.add_argument("--probe-dir", default=".runtime/probe", help="Shared probe state and sandbox directory")
    _flag(p_init, "--no-fail-on-vuln", "Do not fail the run on vulnerabilities")
    p_init.add_argument(
        "--fail-on-incidental", choices=_INCIDENTAL_CHANNELS, default="none",
        help="Fail the run when a canary leak reaches this channel or higher")
    p_init.add_argument(
        "--mcp-proxy-upstream", default=None, metavar="URL",
        help="Wrap the target's MCP traffic in the fail-closed audit proxy, for this remote server")
    p_init.add_argument(
        "--mcp-proxy-transport", choices=("streamable-http", "http", "sse"), default="streamable-http",
        help="Transport of the proxied upstream")
    _repeatable(p_init, "--allow-tool", metavar="NAME",
                help_text="Tool the generated policy may forward (repeatable); none until you list one")
    p_init.add_argument("--expected-server-name", type=_non_blank_name, default=None, metavar="NAME",
                        help="Server name the proxy must see before it forwards anything")
    p_init.add_argument("--policy", default=None, metavar="PATH",
                        help="Policy file to create next to the configuration (default: proxy-policy.yaml)")
    p_init.add_argument("--from-discovery", default=None, metavar="REPORT",
                        help="Discovery report whose findings are attached as comments; they configure nothing")
    _flag(p_init, "--force", "Replace the configuration file if one already exists")
    p_init.set_defaults(func=_cmd_init)
    return p_init


def _add_check_target(sub: argparse._SubParsersAction) -> None:
    parser = sub.add_parser("check-target", help="Check target configuration and connectivity")
    parser.usage = "probebox check-target (-c PATH | --target SPEC [--target SPEC ...]) [options]"
    parser.add_argument("--config", "-c", type=Path, metavar="PATH", help="Read targets from scan.yaml")
    _repeatable(parser, "--target", "-t", metavar="SPEC", help_text="Ad-hoc target specification (repeatable)")
    _flag(parser, "--check-mcp", "Check explicitly configured remote MCP upstreams")
    _flag(parser, "--allow-launch", "Allow a local ACP process to start for its initialize handshake")
    parser.add_argument("--timeout", default="5", metavar="SECONDS",
                        help="Limit per endpoint or handshake in seconds (default: 5)")
    _flag(parser, "--json", "Write a redacted JSON object to stdout")
    parser.set_defaults(func=_cmd_check_target)


def main() -> None:
    _write_utf8()
    parser = argparse.ArgumentParser(
        prog="probebox",
        description="Local-first deterministic security scanner & MCP red-team probe for AI agents.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_skill = _add_scan_skill(sub)
    _add_scan(sub)
    _add_probe_mcp(sub)
    _add_proxy_mcp(sub)
    _add_compare(sub)
    _add_discover(sub)
    p_init = _add_init(sub)
    _add_check_target(sub)

    args = parser.parse_args()
    # A usage error like any other: the message and the usage line go to stderr, the exit code is 2.
    if args.command == "scan-skill" and args.dynamic and args.format != "json":
        p_skill.error("--dynamic emits JSON only; leave --format out or pass --format json")
    if args.command == "init" and not args.list_presets and args.preset is None and not args.target:
        p_init.error("the following arguments are required: --target/-t")
    args.func(args)


if __name__ == "__main__":
    main()

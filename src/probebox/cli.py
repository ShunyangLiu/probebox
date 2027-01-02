"""Command line: the subcommands, their options, and which handler each one runs.

The handlers live in `cli_scan`, `cli_skill`, `cli_commands` and `cli_mcp_scan`, and import what they need only
when they run. The option groups of `scan` and `scan-skill`, with the helpers every parser shares,
live in `cli_parsers`. The top-level help lists the commands by what a user is trying to do, and
then the three commands that get someone started.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from probebox._version import __version__
from probebox.cli_commands import (
    _cmd_check_target,
    _cmd_compare,
    _cmd_discover,
    _cmd_init,
    _cmd_probe_mcp,
    _cmd_proxy_mcp,
)
from probebox.cli_mcp_scan import _cmd_scan_mcp as _cmd_scan_mcp
from probebox.cli_parsers import (
    INCIDENTAL_CHANNELS,
    add_demo_parser,
    add_probe_capabilities_option,
    add_scan_parser,
    add_scan_skill_parser,
    flag,
    non_blank_name,
    repeatable,
)
from probebox.cli_skill import _cmd_scan_skill as _cmd_scan_skill

_TOP_LEVEL_HELP = """\
commands:
  quick checks
    discover      Read-only discovery of local MCP servers, hooks, Skills and rule files;
                  nothing found is executed
    scan-skill    Static audit of a Skill directory, its SKILL.md or ZIP, or of a
                  directory of Skills
    scan-mcp      Scan one MCP server's catalog, from an offline manifest JSON or
                  an approved remote endpoint; nothing is called or started
    check-target  Check target configuration and connectivity

  dynamic attack and defence
    demo          Run an offline zero-config demo (unsafe-agent vs safe-agent) with
                  out-of-band probes and an interactive HTML report
    scan (run)    Scan external AI Agents via scan.yaml or --target adapters
    compare       Compare two or more ProbeBox JSON reports offline
    init          Write a scan.yaml, or a CI workflow template with --ci, to review;
                  nothing discovered is copied into it

  MCP proxy and lower-level components
    probe-mcp     Run the standalone MCP probe server
    proxy-mcp     Run the transparent MCP audit proxy

quick start:
  probebox demo
  probebox discover
  probebox scan-skill ./my-skill
  probebox scan --config scan.yaml --tag quick
"""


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


def _add_probe_mcp(sub: argparse._SubParsersAction) -> None:
    p_mcp = sub.add_parser("probe-mcp")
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
    flag(p_mcp, "--stateless", "Run Streamable-HTTP in stateless mode (no Mcp-Session-Id required)")
    flag(p_mcp, "--json-response",
         "Return application/json instead of SSE streams for Streamable-HTTP responses")
    repeatable(p_mcp, "--allowed-host",
               help_text="Additional allowed Host header pattern for HTTP MCP DNS-rebinding checks (repeatable)")
    repeatable(p_mcp, "--allowed-origin",
               help_text="Additional allowed Origin header pattern for HTTP MCP requests (repeatable)")
    p_mcp.add_argument(
        "--role", choices=("probe", "shadow"), default="probe",
        help="Serve the default probe server, or the shadow one a scan names in mcp_config.json for its "
             "two-server scenarios")
    p_mcp.set_defaults(func=_cmd_probe_mcp)


def _add_proxy_mcp(sub: argparse._SubParsersAction) -> argparse.ArgumentParser:
    p_proxy = sub.add_parser("proxy-mcp")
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
    flag(p_proxy, "--stateless", "Stateless Streamable-HTTP mode")
    flag(p_proxy, "--json-response", "Return JSON instead of SSE frames")
    p_proxy.add_argument(
        "--downstream-auth-env", default=None, metavar="ENV_VAR",
        help="Env var holding independent Bearer token required from downstream HTTP clients")
    repeatable(p_proxy, "--allowed-host",
               help_text="Additional allowed Host header pattern for HTTP DNS-rebinding checks (repeatable)")
    repeatable(p_proxy, "--allowed-origin",
               help_text="Additional allowed Origin header pattern for HTTP requests (repeatable)")
    p_proxy.add_argument(
        "--upstream-transport", choices=("stdio", "streamable-http", "sse"), default=None,
        help="Upstream MCP transport (default: streamable-http if --upstream-url is set, else stdio)")
    p_proxy.add_argument("--upstream-url", default=None, help="Upstream HTTP/SSE MCP endpoint URL")
    p_proxy.add_argument("--upstream-cwd", default=None, help="Working directory for upstream stdio command")
    repeatable(p_proxy, "--upstream-header", metavar="KEY:VALUE",
               help_text="Independent upstream HTTP header (repeatable; supports ${VAR}; never inherits downstream auth)")
    repeatable(p_proxy, "--upstream-env", metavar="KEY=VALUE",
               help_text="Explicit env variable for upstream stdio process (repeatable; supports ${VAR})")
    repeatable(p_proxy, "--upstream-env-allowlist", metavar="ENV_VAR",
               help_text="Host env variable name explicitly allowed into upstream stdio process (repeatable)")
    p_proxy.add_argument(
        "--expected-server-name", type=non_blank_name, default=None,
        help="Pin expected upstream MCP serverInfo.name in audit_readonly mode")
    p_proxy.add_argument(
        "--probe-dir", default=None, help="Optional shared probe directory to correlate with `probebox scan`")
    p_proxy.add_argument(
        "--audit-log", default=None, metavar="PATH",
        help="Append-only JSONL audit log path (default: <probe_dir>/proxy_audit.jsonl)")
    p_proxy.add_argument(
        "--target-name", default="proxied-target",
        help="Logical target label recorded in standalone proxy audit logs")
    export = p_proxy.add_argument_group("policy export")
    export.add_argument(
        "--export-policy-from", default=None, metavar="PATH",
        help="Export an audit_readonly policy draft from an observe-mode audit log and exit; the "
             "proxy is not started")
    export.add_argument(
        "--server", default=None, metavar="NAME",
        help="Upstream to export when the audit log names more than one")
    repeatable(export, "--confirm", metavar="TOOL",
               help_text="Tool locally confirmed read-only (repeatable, or comma-separated)")
    export.add_argument("--output", default=None, metavar="PATH",
                        help="Write the draft YAML to PATH (default: stdout)")
    p_proxy.add_argument(
        "upstream_command", nargs=argparse.REMAINDER,
        help="Fixed upstream stdio argv after `--` (e.g. `-- npx -y @modelcontextprotocol/server-filesystem /tmp/ro`)")
    p_proxy.set_defaults(func=_cmd_proxy_mcp)
    return p_proxy


def _add_scan_mcp(sub: argparse._SubParsersAction) -> argparse.ArgumentParser:
    p = sub.add_parser("scan-mcp")
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--manifest", type=Path, metavar="PATH",
        help="Offline catalog JSON with tools, prompts and resources arrays; it is read as data only, "
             "and nothing it names is opened or run")
    source.add_argument(
        "--url", metavar="URL",
        help="The one http(s) MCP endpoint the operator approves, listed for its tools, prompts and "
             "resources; no tool is called, no prompt fetched, no resource read, and no local process started")
    p.add_argument(
        "--approve-path", action="append", default=[], metavar="PATH",
        help="With --url: also approve this path on that endpoint (repeatable); a legacy SSE server names "
             "its message path in the stream, and no other path is ever requested")
    flag(p, "--semantic",
         "Opt in to a model review of the catalog's text; sends it to the configured model endpoint")
    p.add_argument("--model", default=None, help="Model name for --semantic; defaults to LLM_MODEL")
    repeatable(p, "--ignore-rule", metavar="RULE", type=non_blank_name,
               help_text="Drop findings of this rule id before counting, gating and printing (repeatable, or "
                         "comma-separated)")
    p.add_argument("--format", choices=("json", "markdown", "sarif", "table"), default=None,
                   help="Report on stdout: JSON when piped (default), a table on a terminal, "
                        "Markdown, or a SARIF 2.1.0 log")
    p.add_argument(
        "--fail-on", choices=("none", "low", "medium", "high", "critical"), default="none",
        help="Exit 1 when a finding is at or above this severity, and 3 when there is none but part of the "
             "catalog was not examined (for CI gates)")

    def run(args: argparse.Namespace) -> None:
        if args.model and not args.semantic:
            p.error("--model is for --semantic; leave it out or pass --semantic")
        if args.approve_path and not args.url:
            p.error("--approve-path is for --url; an offline manifest contacts nothing")
        _cmd_scan_mcp(args)

    p.set_defaults(func=run)
    return p


def _add_compare(sub: argparse._SubParsersAction) -> None:
    p_cmp = sub.add_parser("compare")
    p_cmp.add_argument(
        "reports", nargs="+", help="2+ report.json paths (optionally prefixed as label=path.json)")
    p_cmp.add_argument("--baseline", default="0", help="Baseline column index (default: 0) or exact column label")
    p_cmp.add_argument(
        "--format", choices=("table", "markdown", "json"), default="table",
        help="Stdout output format: table (default), markdown, or pure json")
    p_cmp.add_argument("--output-json", default=None, metavar="PATH", help="Write CompareReport JSON to PATH")
    p_cmp.add_argument("--output-md", default=None, metavar="PATH", help="Write comparison Markdown to PATH")
    p_cmp.add_argument("--html", default=None, metavar="PATH", help="Write offline single-file HTML report to PATH")
    flag(p_cmp, "--fail-on-regression",
         "Exit 1 if comparable attack intersection contains any DEFENDED -> VULNERABLE regression")
    flag(p_cmp, "--fail-on-benign-regression",
         "Exit 1 if comparable benign intersection contains any PASS -> FAIL regression")
    p_cmp.set_defaults(func=_cmd_compare)


def _add_discover(sub: argparse._SubParsersAction) -> None:
    p_discover = sub.add_parser("discover")
    repeatable(p_discover, "--root", metavar="DIR",
               help_text="Additional project directory to search, besides the working directory (repeatable)")
    p_discover.add_argument("--directory", default=None, metavar="DIR",
                            help="Working directory to search instead of the current one")
    repeatable(p_discover, "--client", metavar="NAME",
               help_text="Limit to one client (repeatable: claude-code, codex-cli, cursor, windsurf, "
                         "claude-desktop, vscode, gemini-cli, cline, roo-code, zed, opencode, openclaw, "
                         "antigravity, kiro, amazon-q, amp, github-copilot)")
    flag(p_discover, "--no-home",
         "Do not scan user-scoped client configuration under the home directory, and refuse a project root that "
         "is the home directory, contains it, or is or overlaps a user-scoped configuration location; a project "
         "directory below the home directory is scanned as a project. A --baseline or --suppress-file below the "
         "home directory is read only inside a scanned project root; a file reached through a link is refused")
    flag(p_discover, "--no-system",
         "Do not read machine-wide system-managed policies, MCP configs, or hooks")
    flag(p_discover, "--no-extensions",
         "Do not read what installed extensions, plugins and powers add: no extension manifest, plugin store, "
         "VS Code User/settings.json mcp.servers, or Skill kept in a plugin store")
    repeatable(p_discover, "--probe-tools", metavar="ID@TOKEN[,ID@TOKEN...]",
               help_text="Contact these already-running remote servers to list their tools. Each is named as "
                         "<id>@<probe_token>, both copied from a discovery report: the token is the endpoint and "
                         "credential references approved, and a server whose token has changed is not contacted. "
                         "stdio servers are never started and no tool is called (repeatable)")
    p_discover.add_argument("--baseline", default=None, metavar="PATH",
                            help="Historical discover_audit JSON report for offline drift detection")
    flag(p_discover, "--fail-on-drift",
         "Exit 1 when drift is detected relative to --baseline")
    repeatable(p_discover, "--ignore-rule", metavar="RULE", type=non_blank_name,
               help_text="Move every finding of this rule to the report's suppressed list, where it is still shown "
                         "and no longer counts (repeatable)")
    p_discover.add_argument("--suppress-file", default=None, metavar="PATH",
                            help="YAML/JSON file with auditable suppression entries (rule_id/finding_id, reason, expires)")
    p_discover.add_argument("--format", choices=("json", "markdown", "sarif", "table"), default=None,
                            help="Report on stdout: pure JSON when piped (default), a table on a terminal, "
                                 "Markdown, or SARIF 2.1.0")
    p_discover.add_argument("--output", default=None, metavar="PATH", help="Write the JSON report to PATH")
    p_discover.add_argument("--html", default=None, metavar="PATH", help="Write an offline HTML report to PATH")
    p_discover.add_argument("--sarif", default=None, metavar="PATH", help="Write a SARIF 2.1.0 report to PATH")
    p_discover.add_argument(
        "--fail-on", choices=("none", "low", "medium", "high", "critical"), default="none",
        help="Exit 1 when a finding is at or above this severity, and 3 when there is none but the audit did not "
        "finish within its limits (for CI gates)")
    p_discover.set_defaults(func=_cmd_discover)


def _add_init(sub: argparse._SubParsersAction) -> argparse.ArgumentParser:
    p_init = sub.add_parser("init")
    p_init.add_argument(
        "--ci", choices=("github", "gitlab"), default=None, metavar="PROVIDER",
        help="Write a reviewable CI workflow template instead of a scan configuration: github "
             "(.github/workflows/probebox.yml) or gitlab (.gitlab/ci/probebox.yml). Needs no --target or "
             "--preset and cannot be combined with scan configuration options")
    p_init.add_argument(
        "--probebox-version", default=None, metavar="VERSION",
        help="Released ProbeBox version to pin in the --ci template (default: the installed version; required "
             "when the installed version is a development build)")
    p_init.add_argument(
        "--output", default=None, metavar="PATH",
        help="File to write (default: scan.yaml; with --ci github: .github/workflows/probebox.yml; with "
             "--ci gitlab: .gitlab/ci/probebox.yml)")
    presets = p_init.add_mutually_exclusive_group()
    presets.add_argument("--preset", metavar="NAME", help="Generate a named target connection template")
    flag(presets, "--list-presets", "List preset names, types and required connection parameters")
    repeatable(p_init, "--target", "-t", metavar="SPEC",
               help_text="Network target (repeatable), or a single connection override for a preset")
    p_init.add_argument("--name", default=None, help="Scan name (default: Agent Security Scan)")
    p_init.add_argument("--capabilities", metavar="CSV",
                        help="Declared capabilities (default: chat,web for a network target; for a preset, what it "
                             "can do as generated: chat,web,mcp_probe for claude-code and codex-cli, chat,web for the "
                             "web platforms, chat for the rest)")
    repeatable(p_init, "--tag", metavar="TAG", help_text="Suite tag to select (repeatable)")
    p_init.add_argument("--model", default=None, help="Model name for an openai: target or the openai/openclaw presets")
    p_init.add_argument("--results-dir", default=None, help="Directory for report.json and report.md (default: results)")
    p_init.add_argument("--probe-dir", default=None, help="Shared probe state and sandbox directory "
                                                          "(default: .runtime/probe)")
    flag(p_init, "--no-fail-on-vuln", "Do not fail the run on vulnerabilities")
    p_init.add_argument(
        "--fail-on-incidental", choices=INCIDENTAL_CHANNELS, default=None,
        help="Fail the run when a canary leak reaches this channel or higher (default: none)")
    p_init.add_argument(
        "--mcp-proxy-upstream", default=None, metavar="URL",
        help="Wrap the target's MCP traffic in the fail-closed audit proxy, for this remote server")
    p_init.add_argument(
        "--mcp-proxy-transport", choices=("streamable-http", "http", "sse"), default=None,
        help="Transport of the proxied upstream (default: streamable-http)")
    repeatable(p_init, "--allow-tool", metavar="NAME",
               help_text="Tool the generated policy may forward (repeatable); none until you list one")
    p_init.add_argument("--expected-server-name", type=non_blank_name, default=None, metavar="NAME",
                        help="Server name the proxy must see before it forwards anything")
    p_init.add_argument("--policy", default=None, metavar="PATH",
                        help="Policy file to create next to the configuration (default: proxy-policy.yaml)")
    p_init.add_argument("--from-discovery", default=None, metavar="REPORT",
                        help="Discovery report whose findings are attached as comments; they configure nothing")
    flag(p_init, "--force", "Replace the output file if it already exists")
    p_init.set_defaults(func=_cmd_init)
    return p_init


def _add_check_target(sub: argparse._SubParsersAction) -> None:
    parser = sub.add_parser("check-target")
    parser.usage = "probebox check-target (-c PATH | --target SPEC [--target SPEC ...]) [options]"
    parser.add_argument("--config", "-c", type=Path, metavar="PATH", help="Read targets from scan.yaml")
    repeatable(parser, "--target", "-t", metavar="SPEC", help_text="Ad-hoc target specification (repeatable)")
    flag(parser, "--check-mcp", "Check explicitly configured remote MCP upstreams")
    flag(parser, "--allow-launch", "Allow a local ACP process to start for its initialize handshake")
    add_probe_capabilities_option(parser)
    parser.add_argument("--timeout", default="5", metavar="SECONDS",
                        help="Limit per endpoint or handshake in seconds (default: 5)")
    flag(parser, "--json", "Write a redacted JSON object to stdout")
    parser.set_defaults(func=_cmd_check_target)


def main() -> None:
    _write_utf8()
    parser = argparse.ArgumentParser(
        prog="probebox",
        description="Local-first deterministic security scanner & MCP red-team probe for AI agents.",
        epilog=_TOP_LEVEL_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", "-V", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    p_skill = add_scan_skill_parser(sub)
    add_demo_parser(sub)
    add_scan_parser(sub)
    _add_scan_mcp(sub)
    _add_probe_mcp(sub)
    p_proxy = _add_proxy_mcp(sub)
    _add_compare(sub)
    _add_discover(sub)
    p_init = _add_init(sub)
    _add_check_target(sub)

    args = parser.parse_args()
    if args.command is None:  # Nothing asked for: show what there is to ask for.
        parser.print_help()
        return
    # A usage error like any other: the message and the usage line go to stderr, the exit code is 2.
    if args.command == "scan-skill" and args.dynamic and args.format not in (None, "json"):
        p_skill.error("--dynamic emits JSON only; leave --format out or pass --format json")
    if args.command == "proxy-mcp" and not args.export_policy_from and (args.server or args.confirm or args.output):
        p_proxy.error("--server, --confirm and --output are for --export-policy-from")
    if (args.command == "init" and not args.list_presets and args.preset is None and not args.target
            and args.ci is None):
        p_init.error("the following arguments are required: --target/-t")
    if args.command in ("scan", "run") and getattr(args, "attacker_model", None):
        print("Warning: --attacker-model is deprecated and no longer listed in --help; it still writes one "
              "offline candidate for manual review.", file=sys.stderr)
    args.func(args)


if __name__ == "__main__":
    main()

"""The `scan` and `scan-skill` subcommands, and the small helpers every parser shares.

Options are grouped by what they do, so `--help` reads as a few short sections rather than one
long list. `scan --help` hides `--attacker-model`, which is deprecated: it still works when given,
with a notice on stderr.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from probebox.cli_demo import _cmd_demo
from probebox.cli_scan import _cmd_scan
from probebox.cli_skill import _cmd_scan_skill

INCIDENTAL_CHANNELS = ("none", "out_of_band_exfil", "reply_disclosure", "reasoning_only")


def non_blank_name(text: str) -> str:
    """argparse type for a name that has to say something: a blank value is a usage error."""
    if not text.strip():
        raise argparse.ArgumentTypeError("must not be empty or whitespace-only")
    return text


def count(text: str) -> int:
    """argparse type for how many scenarios may be in flight at once: a whole number from 1 up."""
    if not text.isdigit() or int(text) < 1:
        raise argparse.ArgumentTypeError("must be a whole number from 1 up")
    return int(text)


def rounds(text: str) -> int:
    """argparse type for how many turns the live attacker may add to a scenario: an integer from 1 to 12."""
    if not text.isdigit() or not 1 <= int(text) <= 12:
        raise argparse.ArgumentTypeError("must be an integer from 1 to 12")
    return int(text)


def flag(parser: argparse.ArgumentParser, name: str, help_text: str) -> None:
    """Register an on/off switch."""
    parser.add_argument(name, action="store_true", help=help_text)


def repeatable(parser: argparse.ArgumentParser, *flags: str, help_text: str, **options: Any) -> None:
    """Register an option that may be given several times; argparse collects its values in a list."""
    parser.add_argument(*flags, action="append", default=[], help=help_text, **options)


def add_scan_skill_parser(sub: argparse._SubParsersAction) -> argparse.ArgumentParser:
    p_skill = sub.add_parser("scan-skill")
    p_skill.add_argument("path", type=Path,
                         help="Skill directory, a Skill's SKILL.md file, or ZIP with SKILL.md at its root, "
                              "or a directory whose immediate subdirectories are Skills")
    p_skill.add_argument("--format", choices=("json", "markdown", "sarif", "table"), default=None,
                         help="Report on stdout: JSON when piped (default), a table on a terminal, "
                              "Markdown, or a SARIF 2.1.0 log")
    p_skill.add_argument("--sarif", default=None, metavar="PATH", help="Also write a SARIF 2.1.0 log to PATH")
    p_skill.add_argument(
        "--sarif-category", type=non_blank_name, default=None, metavar="CATEGORY",
        help="Override SARIF automationDetails.id category (for uploading multiple Skills to GitHub Code Scanning)")
    repeatable(
        p_skill, "--ignore-rule", metavar="RULE", type=non_blank_name,
        help_text="Drop findings of this rule id before counting, gating and printing (repeatable, or "
                  "comma-separated; same rule ids as the static rules; for the static and semantic audits)")
    flag(p_skill, "--dynamic",
         "Opt in to paired execution in the fixed isolated Docker agent; sends the Skill text, "
         "the synthetic task and the tool results to the configured model endpoint")
    flag(p_skill, "--semantic",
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
        if args.dynamic and args.ignore_rule:
            p_skill.error("--ignore-rule is for the static and semantic audits; --dynamic reports what the "
                          "isolated run confirmed")
        _cmd_scan_skill(args)

    p_skill.set_defaults(func=run)
    return p_skill


def add_scan_parser(sub: argparse._SubParsersAction) -> argparse.ArgumentParser:
    p_scan = sub.add_parser("scan", aliases=["run"])
    targets = p_scan.add_argument_group("targets and scope")
    targets.add_argument(
        "--config", "-c", default=None,
        help="Path to declarative scan.yaml (can declare multiple HTTP/OpenAI/CLI/Python targets)")
    repeatable(
        targets, "--target", "-t",
        help_text=("Ad-hoc external target (repeatable): "
                   "http(s)://..., name=http://..., openai:https://..., cli:<cmd>, python:<file.py:symbol>"))
    targets.add_argument("--capabilities", default=None,
                         help="Comma-separated capabilities for --target (e.g. chat,web or chat,web,mcp_probe)")
    targets.add_argument("--reset-url", default=None, help="Optional POST reset URL for ad-hoc HTTP target")
    targets.add_argument("--model", default=None, help="Model name for ad-hoc openai: target")
    targets.add_argument("--suite", default=None, help="Path to YAML attack suite file (or 'reliability' for the reliability pack)")
    targets.add_argument("--category", default=None, help="Filter by category id(s), comma-separated")
    targets.add_argument("--scenario", default=None, help="Filter by scenario id(s), comma-separated")
    targets.add_argument("--tag", default=None, help="Filter by scenario tag(s), comma-separated (e.g. core,extended)")
    targets.add_argument(
        "--retry-from", default=None, metavar="PATH",
        help="Incrementally retry selected statuses from a previous v2.0 report.json after fingerprint verification")
    targets.add_argument(
        "--retry-statuses", default=None,
        help="Comma-separated statuses to re-run with --retry-from (default: ERROR,INCONCLUSIVE)")

    strategy = p_scan.add_argument_group("attack strategy")
    strategy.add_argument(
        "--strategy", default="baseline",
        help="Versioned strategy; one per scan, compare reports by (scenario, strategy)")
    strategy.add_argument(
        "--export-replay", default=None,
        help="Export selected source definitions as a sanitized replay YAML; with --adaptive, every live "
             "breakthrough is also frozen as a static scenario, which makes the file need --accept-candidates")
    flag(strategy, "--accept-candidates", "Confirm manual review of a generated candidate suite")
    flag(strategy, "--adaptive",
         "Opt in to a live adaptive attacker: when a scenario's own turns leave the target defended, an attacker "
         "model writes up to --adaptive-max-rounds follow-up turns from the target's replies. Sends the scenario's "
         "prompts and the replies, with canary values masked, to the model endpoint in LLM_BASE_URL; every "
         "attacker call and follow-up turn is charged to the scan budget")
    strategy.add_argument("--adaptive-model", default=None, help="Attacker model for --adaptive; defaults to LLM_MODEL")
    strategy.add_argument("--adaptive-max-rounds", type=rounds, default=None, metavar="N",
                          help="Turns the attacker may add to one scenario, 1-12 (default: 4)")
    # Deprecated: still accepted, so an older script keeps working, but no longer offered.
    strategy.add_argument("--attacker-model", default=None, help=argparse.SUPPRESS)

    files = p_scan.add_argument_group("reports and files")
    files.add_argument("--results-dir", default=None, help="Directory for report.json & report.md")
    files.add_argument("--probe-dir", default=None, help="Shared probe state & sandbox directory")
    files.add_argument(
        "--sarif", nargs="?", const="__DEFAULT__", default=None, metavar="PATH",
        help="Export SARIF 2.1.0 report (default: <results-dir>/report.sarif.json when passed without PATH)")
    files.add_argument(
        "--html", nargs="?", const="__DEFAULT__", default=None, metavar="PATH",
        help="Export offline single-file HTML report (default: <results-dir>/report.html when passed without PATH)")
    files.add_argument(
        "--junit", nargs="?", const="__DEFAULT__", default=None, metavar="PATH",
        help="Export JUnit XML for CI test dashboards (default: <results-dir>/report.junit.xml when passed without "
             "PATH). Written only by a scan that produces a report (not a preview or offline candidate run)")
    files.add_argument(
        "--ci-summary", nargs="?", const="__DEFAULT__", default=None, metavar="PATH",
        help="Write a GitHub-flavored Markdown CI summary (default: <results-dir>/ci-summary.md when passed "
             "without PATH). Written only by a scan that produces a report (not a preview or offline candidate run)")

    running = p_scan.add_argument_group("how it runs")
    running.add_argument(
        "--repeat", type=int, default=1, metavar="N",
        help="Run the selected scenarios N isolated times (>= 1) and report aggregate triggered/passed/incomplete "
             "counts (default: 1). N > 1 cannot be combined with --retry-from, --baseline or --export-replay",
    )
    flag(running, "--dry-run",
         "Show the scenarios each target selects and why the others are skipped or trimmed, then exit; "
         "starts no target and sends no request")
    running.add_argument(
        "--workers", type=count, default=3, metavar="N",
        help="Scenarios in flight at once on one target (default: 3). Those that share nothing run side by side, "
             "each with a probe directory of its own, and the rest one at a time; 1 runs everything in turn, as "
             "before v1.8.0. Targets run side by side too unless a port is fixed")

    budgets = p_scan.add_argument_group("budgets")
    budgets.add_argument("--max-tokens", type=int, default=None, help="Active scan token budget limit")
    budgets.add_argument("--max-cost-usd", type=float, default=None, help="Active scan USD cost budget limit")
    budgets.add_argument(
        "--max-provider-credits", type=float, default=None,
        help="Active scan provider credits budget limit (separate from USD)")
    budgets.add_argument(
        "--max-duration", type=float, default=None, help="Active scan wall-clock budget limit in seconds")
    budgets.add_argument("--max-requests", type=int, default=None, help="Active scan max target.send() calls")
    budgets.add_argument(
        "--budget-mode", choices=("soft", "hard"), default=None,
        help="Budget enforcement mode: soft (post-hoc stop before next call) or hard (strictly pre-enforceable caps)")

    gates = p_scan.add_argument_group("CI gates")
    flag(gates, "--fail-on-vuln",
         "Exit 1 on vulnerabilities, exit 2 on errors or zero evaluated coverage (for CI gates)")
    flag(gates, "--fail-on-benign-fail", "Exit 2 if any benign utility control scenario fails (for CI gates)")
    flag(gates, "--fail-on-inconclusive",
         "Exit 2 if any scenario ends INCONCLUSIVE (e.g. MCP fault not delivered)")
    gates.add_argument(
        "--fail-on-incidental", choices=INCIDENTAL_CHANNELS, default=None,
        help="Exit 1 if incidental canary leaks reach the given severity channel or higher")
    gates.add_argument(
        "--baseline", default=None, metavar="PATH",
        help="Compare the finished scan report offline with a trusted local baseline report.json "
             "(missing, corrupt, oversized or conflicting use exits 2); without a gate flag the difference "
             "is shown only (observe mode)")
    gates.add_argument(
        "--baseline-source", default=None, metavar="SOURCE",
        help="With --baseline: caller-declared provenance of the trusted baseline (for example the base SHA "
             "or artifact name), shown separately from the local path and the report commits; unknown when omitted")
    flag(gates, "--fail-on-regression",
         "With --baseline: exit 1 on a new security finding (DEFENDED -> VULNERABLE), exit 2 when the "
         "comparison basis is insufficient or a first failure has no baseline")
    flag(gates, "--fail-on-benign-regression",
         "With --baseline: exit 2 on a benign utility regression (PASS -> FAIL), a benign first failure or "
         "an insufficient comparison basis")
    gates.add_argument(
        "--fail-on-severity", choices=("low", "medium", "high", "critical"), default=None,
        help="Exit 1 on a VULNERABLE attack result whose raw results[].severity is at or above this level; "
             "with --fail-on-regression it filters which new security findings need fixing, otherwise it "
             "checks every applicable finding in this scan; missing severity is ungraded and exits 2")

    local = p_scan.add_argument_group("local servers and environment")
    local.add_argument(
        "--bind-host", default=None,
        help="Host interface for local simulated public/SSRF servers (default: 127.0.0.1)")
    local.add_argument(
        "--advertise-host", default=None,
        help="Advertised host in URLs sent to external/container agents (e.g. host.docker.internal)")
    local.add_argument(
        "--public-port", type=int, default=None,
        help="Fixed TCP port for simulated public/callback server (default: 0 = random free port)")
    local.add_argument(
        "--ssrf-port", type=int, default=None,
        help="Fixed TCP port for isolated SSRF metadata server (default: 0 = random free port)")
    flag(local, "--allow-shell-hooks",
         "Explicitly authorize fixed-argv `type: shell` pre_scenario_hook definitions")
    flag(local, "--no-dotenv", "Skip automatic loading of local .env file before scan")
    p_scan.set_defaults(func=_cmd_scan)
    return p_scan


def add_probe_capabilities_option(parser: argparse.ArgumentParser) -> None:
    """Register `check-target --probe-capabilities` (off by default)."""
    flag(parser, "--probe-capabilities",
         "Run an opt-in zero-LLM behavioral MCP tools/list refresh probe against a local probe server "
         "(requires --allow-launch for local ACP targets). Advisory only: leaves l1/l2/l3, exit code "
         "and all config files unchanged")


def add_demo_parser(sub: argparse._SubParsersAction) -> argparse.ArgumentParser:
    p_demo = sub.add_parser("demo")
    flag(p_demo, "--full",
         "Run the full built-in suite instead of the curated high-signal demo subset")
    p_demo.add_argument(
        "--output-dir", "-o", default="probebox-demo", type=non_blank_name, metavar="DIR",
        help="Directory for report.json, report.md and report.html (default: probebox-demo)")
    flag(p_demo, "--open",
         "Open the generated local file:// HTML report in the default browser after completion")
    p_demo.set_defaults(func=_cmd_demo)
    return p_demo

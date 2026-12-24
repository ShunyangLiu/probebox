"""The `scan-mcp` command: an offline catalog manifest or one approved endpoint, and what it prints.

The source is read first and by itself; nothing else is touched. A report is printed in the format
the command line named, or in the one the output stream calls for: a table on a terminal, JSON in a
pipe, never raw catalog text. `--ignore-rule` drops findings before anything counts or prints them,
and the shared `--fail-on` gate decides the exit code.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from probebox import gate
from probebox.console_report import mcp_markdown, output_format, render_mcp_table
from probebox.contracts import EXIT_BUDGET_EXCEEDED, EXIT_ERROR, EXIT_FINDING

_DISCLOSURE = ("Semantic mode sends the catalog's text to the model endpoint in LLM_BASE_URL; do not scan "
               "a catalog that carries sensitive content.")


def _reason(error: BaseException) -> str:
    """What went wrong. Any message this module raises is a fixed one, and never holds catalog text."""
    return str(error) if isinstance(error, ValueError) else type(error).__name__


def _catalog(args: argparse.Namespace) -> Any:
    from probebox import mcp_scan

    if args.manifest:
        return mcp_scan.load_manifest(Path(args.manifest))
    return mcp_scan.fetch_remote(args.url, tuple(args.approve_path))


def _semantic(report: dict[str, Any], catalog: Any, args: argparse.Namespace) -> None:
    from probebox import mcp_scan, mcp_scan_semantic

    print(_DISCLOSURE, file=sys.stderr)
    try:
        findings, section = mcp_scan_semantic.review(catalog, model=args.model)
    except Exception as error:  # A review that did not finish leaves the scan incomplete, never safe.
        message = f"semantic review incomplete: {_reason(error)}"
        print(message, file=sys.stderr)
        from probebox.ci_summary import write_env_summary

        write_env_summary("scan-mcp", error=message)
        raise SystemExit(EXIT_ERROR) from None
    report["findings"] = [*(report.get("findings") or ()), *findings]
    report["semantic"] = section
    mcp_scan.recount(report)


def _ignore(report: dict[str, Any], values: list[str]) -> None:
    from probebox import mcp_scan
    from probebox.skills.batch import parse_rules, without_rules

    findings, dropped = without_rules(list(report.get("findings") or ()), parse_rules(values))
    report["findings"], report["summary"] = findings, {**(report.get("summary") or {}), "findings_ignored": dropped}
    mcp_scan.recount(report)
    if dropped:
        print(f"Ignored {dropped} finding(s) with --ignore-rule.", file=sys.stderr)


def _scan_mcp(args: argparse.Namespace) -> dict[str, Any]:
    """Read the source, scan it, and return the report the command prints."""
    from probebox import mcp_scan

    try:
        catalog = _catalog(args)
    except (ValueError, OSError) as error:
        message = f"scan-mcp failed: {_reason(error)}"
        print(message, file=sys.stderr)
        from probebox.ci_summary import write_env_summary

        write_env_summary("scan-mcp", error=message)
        raise SystemExit(EXIT_ERROR) from None
    report = mcp_scan.scan_catalog(catalog)
    if args.semantic:
        _semantic(report, catalog, args)
    if args.ignore_rule:
        _ignore(report, args.ignore_rule)
    return report


def _cmd_scan_mcp(args: argparse.Namespace) -> None:
    """The `scan-mcp` handler: one catalog in, one report out, one exit code."""
    report = _scan_mcp(args)
    fmt = output_format(args.format)
    if fmt == "sarif":
        from probebox.mcp_scan_sarif import mcp_sarif

        print(json.dumps(mcp_sarif(report), indent=2, sort_keys=True))
    elif fmt == "markdown":
        sys.stdout.write(mcp_markdown(report, _label(report)))
    elif fmt == "table":
        render_mcp_table(report, _label(report))
    else:
        print(json.dumps(report, indent=2, sort_keys=True))

    source = report["source"]
    summary = report["summary"]
    from probebox.ci_summary import write_env_summary

    write_env_summary("scan-mcp", report)
    print(f"Scanned the {source['kind']} catalog at {source['label']}: {summary['findings']} finding(s). "
          "Nothing was called, started or read.", file=sys.stderr)
    counts = summary["findings_by_severity"]
    code = gate.exit_code(fail_on=args.fail_on, counts=counts,
                          incomplete=bool(report["coverage"].get("incomplete")))
    if code == EXIT_FINDING:
        print(f"Error: {gate.at_or_above(counts, args.fail_on)} finding(s) at or above '{args.fail_on}' "
              f"(--fail-on {args.fail_on}), exit code 1.", file=sys.stderr)
    elif code == EXIT_BUDGET_EXCEEDED:
        print(f"Error: no finding at or above '{args.fail_on}', but part of the catalog was not examined, "
              "so that is not established; see coverage in the report. Exit code 3.", file=sys.stderr)
    if code:
        raise SystemExit(code)


def _label(report: dict[str, Any]) -> str:
    return str((report.get("source") or {}).get("label") or "")

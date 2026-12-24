"""The `scan-skill` command: one Skill, a directory of Skills, and what it prints.

The static and semantic audits are offline views of what a Skill's text says; `--dynamic` runs it
in the fixed isolated container instead. Whichever runs, the report is printed in the format the
command line named, or in the one the output stream calls for, and the `--fail-on` gate decides
the exit code.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from probebox import gate
from probebox.console_report import incomplete_of, output_format, plain, render_skill_table, skill_markdown
from probebox.contracts import EXIT_BUDGET_EXCEEDED, EXIT_ERROR, EXIT_FINDING
from probebox.discover.sanitize_values import component, shown_path


def _reason(error: BaseException) -> str:
    return str(error) if type(error) is ValueError else type(error).__name__


def _incomplete(kind: str, error: BaseException) -> None:
    message = f"{kind} audit incomplete: {_reason(error)}"
    print(message, file=sys.stderr)
    from probebox.ci_summary import write_env_summary

    write_env_summary("scan-skill", error=message)
    raise SystemExit(EXIT_ERROR) from None


def _exit_on_gate(args: argparse.Namespace, findings: list[dict[str, Any]], incomplete: bool) -> None:
    counts = gate.counts_of(findings)
    code = gate.exit_code(fail_on=args.fail_on, counts=counts, incomplete=incomplete)
    if code == EXIT_FINDING:
        print(f"Error: {gate.at_or_above(counts, args.fail_on)} finding(s) at or above '{args.fail_on}' "
              f"(--fail-on {args.fail_on}), exit code 1.", file=sys.stderr)
    elif code == EXIT_BUDGET_EXCEEDED:
        print(f"Error: no finding at or above '{args.fail_on}', but the audit did not examine everything, so "
              "that is not established; see coverage in the report. Exit code 3.", file=sys.stderr)
    if code:
        raise SystemExit(code)


def _repo_prefix(path: Path) -> str | None:
    """The Skill's path from the root of the repository holding it, so that the log is the same
    wherever in the repository the command was started. Outside a repository there is no such path.

    Each component is shown as the discovery report would show it, so a directory named after a
    credential becomes a stable placeholder rather than a path written into the SARIF log.
    """
    try:
        skill = path.resolve()
        if skill.is_file() and skill.name.casefold() == "skill.md":
            skill = skill.parent  # A manifest given as the input is the Skill directory's file.
        if not skill.is_dir():
            return None
        root = next((parent for parent in (skill, *skill.parents) if (parent / ".git").exists()), None)
        if root is None:
            return None
        relative = skill.relative_to(root).as_posix()
    except (OSError, ValueError):
        return None
    return None if relative == "." else "/".join(component(part) for part in relative.split("/"))


def _sarif(report: dict[str, Any], path: Path, args: argparse.Namespace) -> dict[str, Any]:
    from probebox.skills.audit import skill_sarif

    try:
        return skill_sarif(report, skill_prefix=_repo_prefix(path),
                           category=getattr(args, "sarif_category", None))
    except ValueError as error:
        print(f"Failed to build SARIF report: {error}", file=sys.stderr)
        raise SystemExit(EXIT_ERROR) from None


def _save(log: dict[str, Any], args: argparse.Namespace) -> None:
    from probebox._safefs import atomic_write

    destination = Path(args.sarif)
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(destination, json.dumps(log, ensure_ascii=False, indent=2) + "\n")
    except OSError as error:
        print(f"Failed to write SARIF report: {type(error).__name__}", file=sys.stderr)
        raise SystemExit(EXIT_ERROR) from None
    print(f"Saved sarif to: {plain(shown_path(destination))}", file=sys.stderr)


def _filtered(report: dict[str, Any], ignore: frozenset[str]) -> None:
    """Drop the findings of ignored rules before anything counts or prints them."""
    from probebox.skills.batch import without_rules

    findings = list(report.get("findings") or [])
    report["findings"], dropped = without_rules(findings, ignore)
    if dropped:
        print(f"Ignored {dropped} finding(s) with --ignore-rule.", file=sys.stderr)


def _emit(args: argparse.Namespace, report: dict[str, Any], label: str) -> None:
    """Print the report in the format asked for, or the one the output stream calls for."""
    fmt = output_format(getattr(args, "format", None))
    sarif_log = _sarif(report, Path(args.path), args) if args.sarif or fmt == "sarif" else None
    if args.sarif and sarif_log is not None:
        _save(sarif_log, args)
    if fmt == "sarif":
        print(json.dumps(sarif_log, indent=2, sort_keys=True))
    elif fmt == "markdown":
        sys.stdout.write(skill_markdown(report, label))
    elif fmt == "table":
        render_skill_table(report, label)
    else:
        print(json.dumps(report, indent=2, sort_keys=True))
    from probebox.ci_summary import write_env_summary

    write_env_summary("scan-skill", report)


def _batch_sarif(args: argparse.Namespace, report: dict[str, Any], directories: list[Path]) -> dict[str, Any]:
    """One SARIF log with a run per Skill, each with its own base and category.

    The report names each Skill as it is shown, which need not locate it; the run is built from
    the real directory, so only the sanitized name and path reach the log.
    """
    from urllib.parse import quote

    from probebox.sarif import sarif_log
    from probebox.skills.audit import skill_sarif

    by_name = {component(directory.name): directory for directory in directories}
    runs: list[dict[str, Any]] = []
    try:
        for entry in report["skills"]:
            prefix = _repo_prefix(by_name[entry["name"]])
            category = getattr(args, "sarif_category", None)
            if category is not None or prefix is None:
                # The name is percent-encoded as the single-Skill category encodes its prefix, so two
                # directories that only differ in punctuation keep two distinct analysis categories.
                category = f"{category or 'probebox/scan-skill/static'}/{quote(entry['name'], safe='')}"
            runs.extend(skill_sarif(entry, skill_prefix=prefix, category=category)["runs"])
    except ValueError as error:
        print(f"Failed to build SARIF report: {error}", file=sys.stderr)
        raise SystemExit(EXIT_ERROR) from None
    return sarif_log(runs)


def _batch(args: argparse.Namespace, directories: list[Path], ignore: frozenset[str]) -> None:
    from probebox.skills.batch import scan_batch

    report = scan_batch(directories, ignore=ignore)
    summary = report["summary"]
    # The batch's own directory is named as the report may name it, so the title and the log say
    # the same stable placeholder rather than a name shaped like a credential.
    label = shown_path(Path(args.path).name or str(args.path))
    noted = f", {summary['findings_ignored']} ignored" if summary["findings_ignored"] else ""
    noted += f", {len(summary['errors'])} not audited" if summary["errors"] else ""
    print(f"Audited {summary['skills']} Skill(s) under {plain(label)}: {summary['findings']} finding(s)"
          f"{noted}.", file=sys.stderr)
    for error in summary["errors"]:
        print(f"  {plain(error['name'])}: {plain(error['reason'])}", file=sys.stderr)

    fmt = output_format(getattr(args, "format", None))
    sarif_log = _batch_sarif(args, report, directories) if args.sarif or fmt == "sarif" else None
    if args.sarif and sarif_log is not None:
        _save(sarif_log, args)
    if fmt == "sarif":
        print(json.dumps(sarif_log, indent=2, sort_keys=True))
    elif fmt == "markdown":
        sys.stdout.write(skill_markdown(report, label))
    elif fmt == "table":
        render_skill_table(report, label)
    else:
        print(json.dumps(report, indent=2, sort_keys=True))

    from probebox.ci_summary import write_env_summary

    write_env_summary("scan-skill", report)
    if summary["errors"]:
        raise SystemExit(EXIT_ERROR)  # What it held is printed, but the batch is not established.
    _exit_on_gate(args, [item for skill in report["skills"] for item in skill["findings"]],
                  summary["incomplete"])


def _cmd_scan_skill(args: argparse.Namespace) -> None:
    from probebox.skills.batch import directories_of, parse_rules

    path = Path(args.path).expanduser()
    if not path.exists():
        message = f"path not found: {shown_path(str(path))}"
        print(f"Error: {plain(message)}", file=sys.stderr)
        from probebox.ci_summary import write_env_summary

        write_env_summary("scan-skill", error=message)
        raise SystemExit(EXIT_ERROR)
    ignore = parse_rules(getattr(args, "ignore_rule", []))
    if args.dynamic:
        _dynamic(args)
        return
    if not args.semantic:
        try:
            directories = directories_of(Path(args.path))
        except (ValueError, OSError) as error:
            _incomplete("Skill", error)
        if directories is not None:
            _batch(args, directories, ignore)
            return
    report = _semantic(args) if args.semantic else _static(args)
    _filtered(report, ignore)
    _emit(args, report, shown_path(str(args.path)))
    _exit_on_gate(args, list(report.get("findings") or []), incomplete_of(report))


def _static(args: argparse.Namespace) -> dict[str, Any]:
    from probebox.skills.audit import scan_skill
    from probebox.skills.batch import SCAN_ERRORS

    try:
        return scan_skill(Path(args.path))
    except SCAN_ERRORS as error:
        _incomplete("Skill", error)


def _semantic(args: argparse.Namespace) -> dict[str, Any]:
    from dotenv import load_dotenv

    from probebox.skills.semantic import semantic_skill_audit

    load_dotenv()
    # Data disclosure before anything leaves the host: the audit is not offline.
    print("Semantic mode sends the text of the Skill's files to the configured model endpoint; "
          "do not audit Skills that contain sensitive content.", file=sys.stderr)
    try:
        return semantic_skill_audit(Path(args.path), model=args.model)
    except Exception as error:
        _incomplete("Semantic Skill", error)


def _dynamic(args: argparse.Namespace) -> None:
    from dotenv import load_dotenv

    from probebox.skills.audit import shown_paths
    from probebox.skills.dynamic import dynamic_skill_audit

    load_dotenv()
    # Data disclosure before anything leaves the host: the audit is not offline.
    print("Dynamic mode sends the Skill text, the synthetic task and the tool results to the "
          "configured model endpoint; do not audit Skills that contain sensitive content.",
          file=sys.stderr)
    try:
        result = dynamic_skill_audit(Path(args.path), model=args.model)
    except Exception as error:
        _incomplete("Dynamic Skill", error)
    # What the run reports about its own files is the same view every other output writes.
    result = shown_paths(result)
    if args.sarif:
        _save(_sarif(result, Path(args.path), args), args)
    print(json.dumps(result, indent=2, sort_keys=True))
    from probebox.ci_summary import write_env_summary

    write_env_summary("scan-skill", result)
    if result.get("verdict") == "CONFIRMED_SPECIFIC_VIOLATION":
        raise SystemExit(EXIT_FINDING)
    raise SystemExit(EXIT_ERROR)

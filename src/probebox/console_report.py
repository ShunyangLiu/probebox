"""Terminal and Markdown views of the two read-only audits: `scan-skill` and `discover`.

Every value here comes from a file on disk, from a path, or from a rule name, and none of it is
trusted: terminal escape sequences and invisible characters are stripped, Rich markup is escaped,
and the console neither highlights nor links anything, so a crafted file name or rule id is shown
as text and never runs as an escape sequence. Markdown is kept from making a link or markup of
that text in the same way.
"""

from __future__ import annotations

import re
import sys
from typing import Any

from probebox import gate

# An OSC sequence (which is how terminals are told to open a link), a CSI sequence, any other
# two-character escape, and a stray bell. The control class below also removes a lone ESC.
_ESCAPE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-_]|\x07")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_FORMAT = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan"}
# Said after a static Skill audit that found nothing: the rules read for known patterns alone.
_SEMANTIC_HINT = ("Static rules only: for a deeper review of what the Skill's text tells an agent to do, run "
                  "again with --semantic (it sends the Skill's text to the model endpoint).")


def output_format(value: str | None) -> str:
    """The format to print: the one asked for, else a table on a terminal and JSON in a pipe."""
    return value or ("table" if sys.stdout.isatty() else "json")


def plain(value: Any) -> str:
    """Untrusted text as one line with no control, escape or invisible character left in it."""
    text = "" if value is None else str(value)
    return re.sub(r"\s+", " ", _CONTROL.sub("", _FORMAT.sub("", _ESCAPE.sub("", text)))).strip()


def cell(value: Any) -> str:
    """A table cell: plain text, with Rich markup escaped so it is shown and never interpreted."""
    from rich.markup import escape

    return escape(plain(value)) or "-"


def _md(value: Any) -> str:
    """Markdown table-cell text: cleaned as for a table cell, then escaped by the discovery views'
    rules, so markup stays text and an address in it is not turned into a link by the reader."""
    from probebox.discover.render import md_span

    return md_span(plain(value))


def incomplete_of(report: dict[str, Any]) -> bool:
    """Whether part of the input was not examined, whichever audit made the report."""
    return bool((report.get("coverage") or {}).get("incomplete")
                or (report.get("semantic") or {}).get("coverage", {}).get("incomplete"))


def truncated_of(report: dict[str, Any]) -> bool:
    """Whether the findings list was shortened for display, every finding still being counted."""
    return bool((report.get("coverage") or {}).get("findings_truncated"))


def _console():
    from rich.console import Console

    return Console(highlight=False, emoji=False)


def _sorted(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rank = {level: index for index, level in enumerate(gate.LEVELS)}
    return sorted(findings, key=lambda item: (rank.get(str(item.get("severity")), 99),
                                              str(item.get("rule_id")), str((item.get("location") or {}).get("path"))))


def _where(item: dict[str, Any]) -> str:
    location = item.get("location") or {}
    where = location.get("path") or (item.get("metadata") or {}).get("server") or "-"
    return f"{where}:{location['start_line']}" if location.get("start_line") else str(where)


def _severity(value: Any):
    from rich.text import Text

    level = plain(value)
    return Text(level, style=_STYLE.get(level, ""))


def _table(headings: list[str], rows: list[list[Any]]):
    from rich.table import Table

    table = Table(header_style="bold", show_lines=False)
    for heading in headings:
        table.add_column(heading, overflow="fold")
    for row in rows:
        table.add_row(*(item if isinstance(item, str) or hasattr(item, "__rich_console__") else str(item)
                        for item in row))
    return table


def _counts_text(counts: dict[str, int]) -> str:
    return ", ".join(f"{level} {counts.get(level, 0)}" for level in gate.LEVELS)


def _list_text(value: Any) -> Any:
    """A list value as one cell: its items joined by commas, and nothing when it is empty (shown as '-')."""
    return ", ".join(str(item) for item in value) if isinstance(value, (list, tuple)) else value


def render_skill_table(report: dict[str, Any], label: str = "") -> None:
    """A Skill audit, or a directory of Skills, as a short table on the terminal."""
    console = _console()
    if report.get("report_type") == "skill_batch_audit":
        _batch_table(console, report, label)
        return
    summary = report.get("summary") or {}
    coverage = report.get("coverage") or {}
    title = f"Skill audit: {cell(label) or 'Skill'}"
    if summary.get("verdict"):
        title += f" (verdict: {cell(summary['verdict'])})"
    console.print(title, highlight=False)
    console.print(f"scanned {coverage.get('scanned', 0)} file(s); incomplete: "
                  f"{'yes' if incomplete_of(report) else 'no'}")
    findings = list(report.get("findings") or [])
    if not findings:
        console.print("No findings.")
        if "semantic" not in report:  # the static rules alone made this report
            console.print(f"[dim]{_SEMANTIC_HINT}[/dim]")
        return
    console.print(_table(["Severity", "Rule", "Where", "Finding"], [
        [_severity(item.get("severity")), cell(item.get("rule_id")), cell(_where(item)),
         cell(item.get("title") or item.get("summary"))] for item in _sorted(findings)]))


def _batch_table(console, report: dict[str, Any], label: str) -> None:
    summary = report["summary"]
    errors = summary.get("errors") or []
    console.print(f"Skill batch audit: {cell(label) or 'directory'}")
    console.print(f"{summary['skills']} Skill(s), {summary['findings']} finding(s) "
                  f"({_counts_text(summary['findings_by_severity'])}), "
                  f"{summary.get('findings_ignored', 0)} ignored, {len(errors)} not audited")
    rows = []
    for skill in report["skills"]:
        counts = gate.counts_of(skill["findings"])
        coverage = skill.get("coverage") or {}
        status = "incomplete" if coverage.get("incomplete") else "scanned"
        rows.append([cell(skill["name"]), coverage.get("scanned", 0), len(skill["findings"]),
                     counts["critical"], counts["high"], counts["medium"], counts["low"], status])
    for error in errors:
        rows.append([cell(error["name"]), "-", "-", "-", "-", "-", "-", "error: " + cell(error["reason"])])
    console.print(_table(["Skill", "Files", "Findings", "Critical", "High", "Medium", "Low", "Status"], rows))
    findings = [(skill["name"], item) for skill in report["skills"] for item in skill["findings"]]
    if findings:
        console.print(_table(["Skill", "Severity", "Rule", "Where", "Finding"], [
            [cell(name), _severity(item.get("severity")), cell(item.get("rule_id")), cell(_where(item)),
             cell(item.get("title") or item.get("summary"))] for name, item in findings]))


def render_discover_table(report: dict[str, Any]) -> None:
    """A discovery report as a short summary, a server list and a findings table."""
    console = _console()
    summary = report.get("summary") or {}
    coverage = report.get("coverage") or {}
    console.print(f"ProbeBox discovery: {summary.get('mcp_servers', 0)} MCP server(s), "
                  f"{summary.get('hooks', 0)} hook(s), {summary.get('skills', 0)} Skill(s), "
                  f"{summary.get('rule_files', 0)} rule file(s); {summary.get('findings', 0)} finding(s) "
                  f"({_counts_text(summary.get('findings_by_severity') or {})})")
    if coverage.get("incomplete"):
        console.print("The audit did not finish within its limits; see the report's coverage section.")
    elif truncated_of(report):
        console.print("The findings list is shortened for display; every finding was still made and counted.")
    servers = [item for item in report.get("mcp_servers") or [] if isinstance(item, dict)]
    if servers:
        console.print(_table(["Server", "Client", "Scope", "Transport", "Capabilities"], [
            [cell(server.get("id")), cell(", ".join(map(str, dict.fromkeys(
                [server.get("client"), *(server.get("shared_clients") or [])])))),
             cell(server.get("scope")), cell(server.get("transport")), cell(_list_text(server.get("capabilities")))]
            for server in servers]))
    findings = [item for item in report.get("findings") or [] if isinstance(item, dict)]
    if findings:
        console.print(_table(["Severity", "Rule", "Source", "Where", "Finding"], [
            [_severity(item.get("severity")), cell(item.get("rule_id")), cell(item.get("source")),
             cell(_where(item)), cell(item.get("summary"))] for item in _sorted(findings)]))
    else:
        console.print("No findings.")


def render_mcp_table(report: dict[str, Any], label: str = "") -> None:
    """An `scan-mcp` report: what the catalog holds, and the findings made against it."""
    console = _console()
    source = report.get("source") or {}
    catalog = report.get("catalog") or {}
    console.print(f"MCP catalog scan: {cell(label) or cell(source.get('label')) or 'catalog'} "
                  f"({cell(source.get('kind'))})")
    console.print(f"tools {catalog.get('tools', 0)}, prompts {catalog.get('prompts', 0)}, "
                  f"resources {catalog.get('resources', 0)}; incomplete: "
                  f"{'yes' if incomplete_of(report) else 'no'}")
    findings = [item for item in report.get("findings") or [] if isinstance(item, dict)]
    if not findings:
        console.print("No findings.")
        return
    console.print(_table(["Severity", "Rule", "Where", "Finding"], [
        [_severity(item.get("severity")), cell(item.get("rule_id")), cell(_where(item)),
         cell(item.get("summary") or item.get("title"))] for item in _sorted(findings)]))


def mcp_markdown(report: dict[str, Any], label: str = "") -> str:
    """An `scan-mcp` report as a short Markdown document."""
    source = report.get("source") or {}
    catalog = report.get("catalog") or {}
    out = [f"# MCP catalog scan: {_md(label or source.get('label') or 'catalog')}", "",
           f"- **Source**: {_md(source.get('kind'))}",
           f"- **Server**: {_md(source.get('server'))}" if source.get("server") else "- **Server**: not named",
           f"- **Tools**: {catalog.get('tools', 0)}",
           f"- **Prompts**: {catalog.get('prompts', 0)}",
           f"- **Resources**: {catalog.get('resources', 0)}",
           f"- **Incomplete**: {'yes' if incomplete_of(report) else 'no'}"]
    for limit in (report.get("coverage") or {}).get("limits") or ():
        out.append(f"- **Limit**: {_md(limit)}")
    findings = [item for item in report.get("findings") or [] if isinstance(item, dict)]
    if not findings:
        out += ["", "No findings."]
        return "\n".join(out) + "\n"
    out += ["", "## Findings", "", "| Severity | Rule | Where | Finding |", "|---|---|---|---|"]
    out += [f"| {_md(item.get('severity'))} | {_md(item.get('rule_id'))} | {_md(_where(item))} | "
            f"{_md(item.get('summary') or item.get('title'))} |" for item in _sorted(findings)]
    return "\n".join(out) + "\n"


def skill_markdown(report: dict[str, Any], label: str = "") -> str:
    """A Skill audit, or a directory of Skills, as a short Markdown document."""
    if report.get("report_type") == "skill_batch_audit":
        return _batch_markdown(report, label)
    coverage = report.get("coverage") or {}
    out = [f"# Skill audit: {_md(label)}", "",
           f"- **Scanned**: {coverage.get('scanned', 0)} file(s)",
           f"- **Incomplete**: {'yes' if incomplete_of(report) else 'no'}"]
    for name, reason in sorted((coverage.get("partial") or {}).items()):
        out.append(f"- **Partial**: {_md(name)}: {_md(reason)}")
    if not report.get("findings"):
        out += ["", "No findings."]
        if "semantic" not in report:  # the static rules alone made this report
            out += ["", _SEMANTIC_HINT]
        return "\n".join(out) + "\n"
    out += ["", "## Findings", "", "| Severity | Rule | Where | Finding |", "|---|---|---|---|"]
    for item in _sorted(report["findings"]):
        out.append(f"| {_md(item.get('severity'))} | {_md(item.get('rule_id'))} | {_md(_where(item))} | "
                   f"{_md(item.get('title') or item.get('summary'))} |")
    return "\n".join(out) + "\n"


def _batch_markdown(report: dict[str, Any], label: str) -> str:
    summary = report["summary"]
    out = [f"# Skill batch audit: {_md(label)}", "",
           f"- **Skills**: {summary['skills']}",
           f"- **Findings**: {summary['findings']} ({_counts_text(summary['findings_by_severity'])})",
           f"- **Ignored**: {summary.get('findings_ignored', 0)}",
           f"- **Not audited**: {len(summary.get('errors') or [])}", "",
           "| Skill | Files | Findings | Critical | High | Medium | Low | Status |",
           "|---|---|---|---|---|---|---|---|"]
    for skill in report["skills"]:
        counts = gate.counts_of(skill["findings"])
        coverage = skill.get("coverage") or {}
        out.append(f"| {_md(skill['name'])} | {coverage.get('scanned', 0)} | {len(skill['findings'])} | "
                   f"{counts['critical']} | {counts['high']} | {counts['medium']} | {counts['low']} | "
                   f"{'incomplete' if coverage.get('incomplete') else 'scanned'} |")
    for error in summary.get("errors") or []:
        out.append(f"| {_md(error['name'])} | - | - | - | - | - | - | error: {_md(error['reason'])} |")
    findings = [(skill["name"], item) for skill in report["skills"] for item in skill["findings"]]
    if findings:
        out += ["", "## Findings", "", "| Skill | Severity | Rule | Where | Finding |", "|---|---|---|---|---|"]
        out += [f"| {_md(name)} | {_md(item.get('severity'))} | {_md(item.get('rule_id'))} | "
                f"{_md(_where(item))} | {_md(item.get('title') or item.get('summary'))} |"
                for name, item in findings]
    return "\n".join(out) + "\n"

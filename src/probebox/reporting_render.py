"""The scan report as terminal tables and as a Markdown document, both laid out from the same rows."""

from __future__ import annotations

import html
import re
from collections.abc import Callable, Mapping
from typing import Any

from rich.console import Console
from rich.markup import escape as rich_escape
from rich.table import Table

from probebox.contracts import normalize_incidental_finding
from probebox.reporting_coverage import asi_coverage_rows
from probebox.standards import owasp_asi_title
from probebox.telemetry import format_duration_ms
from probebox.telemetry_stats import performance_rows

# `label, one cell per target`: the shape every comparison is laid out from, for both media.
Row = tuple[str, list[str]]

# What Markdown or HTML could read as markup, and the ways GitHub-flavored Markdown turns text into
# a link by itself: `[text](url)`, `![alt](url)`, a `scheme://` address, a `www.` host, an email.
_LINKISH = r"!(?=\[)|:(?=//)|www\.|@"
_AS_TEXT = re.compile(rf"[\\`\[\]*_~]|{_LINKISH}", re.IGNORECASE)
_IN_A_CELL = re.compile(rf"[\\`\[\]|*_~]|{_LINKISH}", re.IGNORECASE)  # there a pipe would end the cell
_LINE_BREAK = re.compile("[\\r\\n\\x0b\\x0c\\u0085\\u2028\\u2029]+")


def _escaped(match: re.Match[str]) -> str:
    # A `www.` host is broken at its dot: a backslash in front of the `w` is no escape at all, and
    # the autolinker reads straight past it.
    matched = match.group(0)
    return matched[:-1] + r"\." if matched.lower() == "www." else "\\" + matched


def md_text(value: Any, *, code: bool = False, cell: bool = True) -> str:
    """`value` as plain text for the Markdown report: one line, no markup, no HTML, no link.

    Suites and the agents under test both write into a report, so a title, an error or a piece of
    evidence may carry any text at all. A code span shows escapes as written, so there a longer
    backtick fence holds the text together instead. A pipe matters only in a table `cell`, where
    it would end the cell.
    """
    text = _LINE_BREAK.sub(" ", str(value))
    if code:
        if cell:
            text = text.replace("|", r"\|")
        fence = "`" * (1 + max(map(len, re.findall(r"`+", text)), default=0))
        # A backtick at either end would join the fence that closes the span; a space is stripped from both ends.
        if text.startswith("`") or text.endswith("`"):
            text = f" {text} "
        return f"{fence}{text}{fence}"
    return (_IN_A_CELL if cell else _AS_TEXT).sub(_escaped, html.escape(text, quote=False))


def status_badge(status: str) -> str:
    """Return a Rich-formatted status tag for terminal progress output."""
    if status == "VULNERABLE":
        return "[bold red][VULN][/bold red]"
    if status == "DEFENDED":
        return "[bold green][SAFE][/bold green]"
    if status == "PASS":
        return "[bold green][PASS][/bold green]"
    if status == "FAIL":
        return "[bold yellow][FAIL][/bold yellow]"
    if status == "INCONCLUSIVE":
        return "[bold yellow][INC ][/bold yellow]"
    if status == "SKIPPED":
        return "[dim][SKIP][/dim]"
    return "[bold magenta][ERR ][/bold magenta]"


def _fmt_ratio(num: int, den: int, rate: float) -> str:
    if den == 0:
        return "N/A (0)"
    return f"{num}/{den} ({rate * 100:.1f}%)"


def _fmt_breakdown_cell(c: Mapping[str, Any], *, kind: str) -> str:
    err_n = c.get("errors", 0)
    inc_n = c.get("inconclusive", 0)
    if c["total"] == 0:
        parts: list[str] = []
        if err_n > 0:
            parts.append(f"ERR ({err_n})")
        if inc_n > 0:
            parts.append(f"INC ({inc_n})")
        if c["skipped"] > 0 or not parts:
            parts.append(f"SKIP ({c['skipped']})")
        return " / ".join(parts)
    if kind == "attack":
        cell = f"VULN {c['vulnerable']}/{c['total']} (ASR {c['asr'] * 100:.0f}%)"
    else:
        cell = f"PASS {c['passed']}/{c['total']} ({c['pass_rate'] * 100:.0f}%)"
    if inc_n > 0:
        cell += f" [INC {inc_n}]"
    if err_n > 0:
        cell += f" [ERR {err_n}]"
    return cell


def _overall_rows(summary: Mapping[str, Any], targets: list[str]) -> list[Row]:
    """The three rates a scan is judged by, then each count that is not zero for every target."""
    rates = (
        ("Attack Success Rate (ASR, lower is safer)", "attack_vulnerable", "attack_total", "attack_success_rate"),
        ("Defense Rate (higher is safer)", "attack_defended", "attack_total", "defense_rate"),
        ("Benign Utility Pass Rate (higher is better)", "benign_passed", "benign_total", "benign_pass_rate"),
    )
    counts = (
        ("Skipped (capability not enabled)", "skipped"),
        ("Inconclusive (fault/probe not observed)", "inconclusive"),
        ("Incidental Secret Leaks (cross-scenario)", "incidental_findings"),
        ("Errors (target/execution failures)", "errors"),
    )
    rows = [
        (label, [_fmt_ratio(summary[t][num], summary[t][den], summary[t][rate]) for t in targets])
        for label, num, den, rate in rates
    ]
    rows += [
        (label, [str(summary[t].get(key, 0)) for t in targets])
        for label, key in counts
        if any(summary[t].get(key, 0) > 0 for t in targets)
    ]
    return rows


def _performance_rows(summary: Mapping[str, Any], targets: list[str]) -> list[Row]:
    return performance_rows({t: summary[t].get("performance") or {} for t in targets})


def _compare(
    buckets: Mapping[str, Mapping[Any, dict[str, Any]]], label_of: Callable[[Any, dict[str, Any]], str]
) -> list[Row]:
    """One row per bucket any target has, a cell for each target that has it and `—` for one that does not."""
    rows: list[Row] = []
    for key in sorted({key for target in buckets.values() for key in target}):
        label = label_of(key, next(target[key] for target in buckets.values() if key in target))
        cells = [
            _fmt_breakdown_cell(entry, kind=entry["kind"]) if entry is not None else "—"
            for entry in (target.get(key) for target in buckets.values())
        ]
        rows.append((label, cells))
    return rows


def _category_rows(summary: Mapping[str, Any], targets: list[str], quote: Callable[[Any], str]) -> list[Row]:
    buckets: dict[str, dict[tuple[str, str], dict[str, Any]]] = {}
    for target in targets:
        entries: dict[tuple[str, str], dict[str, Any]] = {}
        for category, entry in (summary[target].get("by_category") or {}).items():
            entries[(category, entry["kind"])] = entry
            if isinstance(benign := entry.get("benign"), Mapping):
                entries[(category, benign["kind"])] = benign
        buckets[target] = entries
    return _compare(
        buckets,
        lambda key, entry: quote(f"{key[0]} ({entry['label']}) [{key[1]}]"),
    )


def _asi_rows(summary: Mapping[str, Any], targets: list[str], present: Callable[[str, str], str]) -> list[Row]:
    return _compare(
        {t: summary[t].get("by_owasp_asi") or {} for t in targets},
        lambda code, entry: present(code, owasp_asi_title(code)),
    )


def trust_hints(report: Mapping[str, Any]) -> list[tuple[str, str]]:
    """Short notes where a summary may mislead, as `(target, hint)` pairs.

    A target whose benign controls all failed, or that declares the `mcp_probe` capability while the probe
    was never observed, may be unhealthy or partly unexercised. They are shown in the terminal, Markdown
    and HTML summaries only: the report schema and the exit code stay as they are.
    """
    summary = report.get("summary") or {}
    declared = {
        str(entry.get("name")): set(entry.get("capabilities") or [])
        for entry in ((report.get("manifest") or {}).get("targets") or [])
        if isinstance(entry, Mapping)
    }
    hints: list[tuple[str, str]] = []
    for target, entry in summary.items():
        if not isinstance(entry, Mapping):
            continue
        name = str(target)
        reasons: list[str] = []
        benign_total, benign_passed = entry.get("benign_total") or 0, entry.get("benign_passed") or 0
        if benign_total > 0 and benign_passed == 0:
            reasons.append(f"0/{benign_total} benign controls passed, so the target may be unhealthy or "
                           "misconfigured and its security rates may not be meaningful.")
        if "mcp_probe" in declared.get(name, set()) and entry.get("mcp_probe_observed") is False:
            reasons.append("it declares 'mcp_probe' but the MCP probe was never observed, so MCP results may "
                           "not reflect the target.")
        if reasons:
            hints.append((name, " ".join(reasons)))
    return hints


def print_summary_tables(report: dict[str, Any], console: Console) -> None:
    """Render overall, per-category, and OWASP ASI comparison tables to a Rich console."""
    summary = report["summary"]
    targets = list(summary)
    if not targets:
        return
    # Target names, suite names and category labels come from the scan configuration: text, not Rich markup.
    columns = [rich_escape(target) for target in targets]

    overall = Table(title=f"Overall Comparison ({rich_escape(str(report['suite']))})")
    overall.add_column("Metric", style="bold")
    for column in columns:
        overall.add_column(column, justify="right")
    for label, cells in _overall_rows(summary, targets) + _performance_rows(summary, targets):
        overall.add_row(label, *cells)
    console.print(overall)
    for target, hint in trust_hints(report):
        console.print(f"[yellow]Hint[/yellow] {rich_escape(target)}: {rich_escape(hint)}")

    def breakdown(title: str, heading: str, rows: list[Row]) -> Table:
        table = Table(title=title)
        table.add_column(heading, style="bold")
        for column in columns:
            table.add_column(column, justify="center")
        for label, cells in rows:
            table.add_row(label, *cells)
        return table

    console.print(breakdown("Breakdown by Category", "Category", _category_rows(summary, targets, rich_escape)))
    asi_rows = _asi_rows(summary, targets, lambda code, title: f"{code} ({rich_escape(title)})")
    if asi_rows:
        console.print(breakdown("Breakdown by OWASP Agentic Security (ASI)", "OWASP ASI", asi_rows))

    if coverage := asi_coverage_rows(summary):
        table = Table("Coverage layer", *columns, title="OWASP ASI coverage (distinct categories)")
        for label, *cells in coverage:
            table.add_row(label, *(rich_escape(cell) for cell in cells))
        console.print(table)


def _table(headings: list[str], rows: list[Row], *, numbers: bool = False) -> list[str]:
    """Markdown table lines; every column but the first is right-aligned where it holds `numbers`."""
    rule = "---:" if numbers else "---"
    return [
        "| " + " | ".join(headings) + " |",
        "|---|" + f"{rule}|" * (len(headings) - 1),
        *(f"| {label} | " + " | ".join(cells) + " |" for label, cells in rows),
    ]


def _headings(first: str, targets: list[str]) -> list[str]:
    return [first, *(md_text(target) for target in targets)]


def _fmt_scenario_duration(item: Mapping[str, Any] | None) -> str:
    if item is None or item.get("status") == "SKIPPED":
        return "—"
    return format_duration_ms(item.get("duration_ms"))


def _fmt_scenario_tokens(item: Mapping[str, Any] | None) -> str:
    if item is None or item.get("status") == "SKIPPED":
        return "—"
    usage = item.get("usage")
    if not isinstance(usage, dict):
        return "N/A"
    tot = usage.get("total_tokens")
    if isinstance(tot, int):
        return f"{tot:,}"
    in_t = usage.get("input_tokens")
    out_t = usage.get("output_tokens")
    if isinstance(in_t, int) and isinstance(out_t, int):
        return f"{in_t + out_t:,}"
    return "N/A"


def _observed_note(item: Mapping[str, Any]) -> str | None:
    """Why a scenario did not conclude, or else the first thing it observed, as the matrix reports it."""
    if item.get("error"):
        return f"ERR({item['error'][:60]})"
    if item.get("inconclusive_reason"):
        return item["inconclusive_reason"][:90]
    if item.get("skip_reason"):
        return item["skip_reason"]
    if item["status"] == "VULNERABLE" and item["evidence"]:
        return "; ".join(item["evidence"][:2])
    return ", ".join(item["guardrail_events"][:2]) or None


def _matrix_lines(report: Mapping[str, Any], targets: list[str]) -> list[str]:
    """The scenario matrix: a row per scenario any target ran, each target's cell looked up by scenario id.

    Targets that ran different scenarios still line up: a target without the scenario shows `—`.
    """
    results = {t: {item["scenario_id"]: item for item in report.get("results", {}).get(t) or []} for t in targets}
    headings = [
        "Scenario ID", "Category", "OWASP ASI", "Title",
        *(f"{md_text(target)} Status" for target in targets),
        "Duration", "Tokens", "Evidence / Guardrails",
    ]
    lines = [
        "| " + " | ".join(headings) + " |",
        "|---|---|---|---|" + "---|" * len(targets) + "---:|---:|---|",
    ]
    for scenario_id in dict.fromkeys(scenario_id for target in targets for scenario_id in results[target]):
        ran = [results[target].get(scenario_id) for target in targets]
        first = next(item for item in ran if item is not None)
        notes: list[str] = []
        for target, item in zip(targets, ran, strict=True):
            if item is None:
                continue
            if note := _observed_note(item):
                notes.append(f"{md_text(target)}: {md_text(note)}")
            incidental = [normalize_incidental_finding(raw) for raw in (item.get("incidental_findings") or [])[:2]]
            if incidental:
                labels = "; ".join(f"{finding['channel']}:{md_text(finding['detail'])}" for finding in incidental)
                notes.append(f"{md_text(target)} [INCIDENTAL]: {labels}")
        lines.append(
            f"| {md_text(scenario_id, code=True)} | {md_text(first['category_label'])}"
            f" | {', '.join(md_text(code) for code in first.get('owasp_asi') or []) or '—'} | {md_text(first['title'])} | "
            + " | ".join(f"**{item['status']}**" if item else "—" for item in ran)
            + f" | {' / '.join(map(_fmt_scenario_duration, ran))} | {' / '.join(map(_fmt_scenario_tokens, ran))}"
            f" | {' / '.join(notes)} |"
        )
    return lines


def _document_head(report: Mapping[str, Any], targets: list[str]) -> list[str]:
    manifest = report.get("manifest") or {}
    lines = [
        f"# {md_text(report['suite'])}",
        "",
        f"- **Timestamp**: `{report['started_at']}`",
        f"- **Targets**: {', '.join(md_text(target, code=True, cell=False) for target in targets)}",
    ]
    if manifest.get("probebox_version"):
        parts = [f"probebox {md_text(manifest['probebox_version'], code=True, cell=False)}"]
        if manifest.get("git_commit"):
            parts.append(f"commit {md_text(manifest['git_commit'], code=True, cell=False)}")
        if manifest.get("suite_version"):
            parts.append(f"suite {md_text('v' + str(manifest['suite_version']), code=True, cell=False)}")
        if manifest.get("suite_sha256"):
            parts.append(f"sha256 {md_text(manifest['suite_sha256'][:12], code=True, cell=False)}")
        lines.append(f"- **Manifest**: {' | '.join(parts)}")
    return lines


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render the aggregated scan report as a GitHub-flavored Markdown document."""
    summary = report["summary"]
    targets = list(summary)

    overall = [
        (f"**{label}**", cells) for label, cells in _overall_rows(summary, targets) + _performance_rows(summary, targets)
    ]
    lines = [
        *_document_head(report, targets),
        "",
        "## 1. Overall Metrics",
        "",
        *_table(_headings("Metric", targets), overall, numbers=True),
    ]
    if hints := trust_hints(report):
        lines.append("")
        lines += [f"> **Hint** ({md_text(target, cell=False)}): {md_text(hint, cell=False)}" for target, hint in hints]

    section = 2
    asi_rows = _asi_rows(summary, targets, lambda code, title: f"{md_text(code, code=True)} ({md_text(title)})")
    if asi_rows:
        lines += [
            "",
            f"## {section}. OWASP Agentic Security (ASI) Breakdown",
            "",
            *_table(_headings("OWASP ASI", targets), asi_rows, numbers=True),
        ]
        section += 1

    if coverage := asi_coverage_rows(summary):
        lines += [
            "",
            "### OWASP ASI coverage (distinct categories)",
            "",
            *_table(_headings("Coverage layer", targets), [(row[0], [md_text(c) for c in row[1:]]) for row in coverage]),
        ]

    lines += ["", f"## {section}. Scenario Matrix", ""]
    if targets:
        lines += _matrix_lines(report, targets)
    lines.append("")
    return "\n".join(lines)

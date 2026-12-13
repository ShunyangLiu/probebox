"""Markdown and HTML views of a discovery report.

Every value in a report is already sanitized, and every view escapes it again on the way out:
the same text may end up in a terminal, in a browser and in a code scanner, and none of those
should ever receive markup from a configuration file. Markdown is also kept from making a link of
text on its own: an address in a suppression reason, in what a hook runs or in a drift entry stays
text, and nothing in a rendered report leads anywhere.

The SARIF view lives in ``probebox.discover.sarif`` and is re-exported here as ``discover_sarif``,
where the generic SARIF exporter of the package looks for it. What every view shares, how a value of a
report becomes text and in what order findings are listed, is defined there.

The HTML view carries no script, so its overview and its filters are stylesheet alone: a radio
checked in the toolbar hides the findings it excludes, through ``:has()``.
"""

from __future__ import annotations

import html
import re
from collections.abc import Mapping
from typing import Any

from probebox.discover.sarif import discover_sarif as discover_sarif
from probebox.discover.sarif import report_text, sorted_by_severity

_DRIFT_SECTIONS = (("servers", "MCP servers"), ("assets", "Skills and rule files"), ("hooks", "Hooks"),
                   ("findings", "Findings"))
# What Markdown gives a meaning to, inside text as well as at the start of a line.
_MARKDOWN = re.compile(r"[`*_\[\]!|<>&\\~]")
# Invisible and directional characters, and every control character: none has a place in a report.
_FORMAT = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
# What GitHub-flavoured Markdown turns into a link without being asked to, wherever it is written: an
# address with a scheme, one that starts with www., and one of mail. Written with an entity in place of
# one character, each reads the same and is no longer a link.
_AUTOLINK = re.compile(r"(?<![\w+.@-])[A-Za-z][A-Za-z0-9+.-]*://|(?<![\w.])www\.|(?<=\w)@(?=\w)")
_ENTITY = str.maketrans({":": "&#58;", ".": "&#46;", "@": "&#64;"})


def md_span(value: Any) -> str:
    """Markdown text that is only text: every character Markdown or HTML could read as markup is
    escaped, control and invisible characters are removed, and newlines are collapsed so untrusted
    text cannot break out of a list item or heading."""
    text = re.sub(r"[\r\n]+", " ", _CONTROL.sub("", _FORMAT.sub("", report_text(value))))
    escaped = _MARKDOWN.sub(lambda match: "\\" + match.group(0), html.escape(text, quote=False))
    return _AUTOLINK.sub(lambda match: match.group(0).translate(_ENTITY), escaped) or "—"


def _md(value: Any) -> str:
    """Markdown table-cell text: the same, on one line."""
    return re.sub(r"\s+", " ", md_span(value)) or "—"


def _rows(report: dict[str, Any], key: str) -> list[dict[str, Any]]:
    return [item for item in report.get(key) or [] if isinstance(item, dict)]


def _shared_placements(asset: dict[str, Any]) -> str:
    return "; ".join(
        f"{placement['client']} ({placement['scope']}, {placement['root']}): "
        f"{report_text(placement['capabilities']) or '—'}"
        for placement in asset.get("placements", ())
    )


def _clients(server: dict[str, Any]) -> list[str]:
    """The client a server is configured for, and any other that reads the same file."""
    return list(dict.fromkeys([str(server.get("client")), *map(str, server.get("shared_clients") or ())]))


def _runs(hook: dict[str, Any]) -> str:
    """What a hook runs, as its sanitized description states it: a program, or where a request goes."""
    launch, url = hook.get("launch") or {}, hook.get("url") or {}
    if launch:
        return str(launch.get("program") or "—") + (" (shell)" if launch.get("shell") else "")
    if url:
        port = f":{url['port']}" if url.get("port") else ""
        return "-> " + (f"{url.get('scheme')}://{url.get('host')}{port}" if url.get("host") else "<destination not shown>")
    return "—"


def _drift(report: dict[str, Any]) -> list[tuple[str, str]]:
    """What differs from the baseline, section by section: how many of each kind of change, and the
    first few names."""
    drift = report.get("drift")
    if not isinstance(drift, dict):
        return []
    lines = [("Compared with", f"the baseline generated {report_text(drift.get('baseline_generated_at') or '—')}: "
                               f"{drift.get('total_changes', 0)} change(s)")]
    for key, label in _DRIFT_SECTIONS:
        section = drift.get(key) or {}
        parts = []
        for change in ("added", "removed", "changed", "updated"):
            if not isinstance(section.get(change), list):
                continue
            items, count = section[change], len(section[change]) + section.get(f"{change}_omitted", 0)
            names = [item if isinstance(item, str) else str(item.get("id") or item.get("finding_id")) for item in items[:5]]
            parts.append(f"{count} {change}" + (f": {', '.join(names)}{', ...' if count > len(names) else ''}"
                                                if count else ""))
        lines.append((label, "; ".join(parts)))
    return lines


def _non_negative_int(value: Any) -> int:
    """Normalize a report count to a non-negative integer before using it in attributes or text."""
    if isinstance(value, bool):
        return 0
    try:
        return max(int(value), 0)
    except (TypeError, ValueError, OverflowError):
        return 0


def _headings(report: dict[str, Any]) -> list[tuple[str, str]]:
    raw_summary = report.get("summary")
    summary = raw_summary if isinstance(raw_summary, Mapping) else {}
    raw_sev = summary.get("findings_by_severity")
    by_severity = raw_sev if isinstance(raw_sev, Mapping) else {}
    generated = report.get("generated_by") or {}
    platform = report.get("platform") or {}
    scope = report.get("scope") or {}
    findings = (f"{_non_negative_int(summary.get('findings', 0))}: "
                + ", ".join(f"{level} {_non_negative_int(by_severity.get(level, 0))}"
                            for level in ("critical", "high", "medium", "low")))
    suppressed = _non_negative_int(summary.get("suppressed_findings", 0))
    if suppressed:
        findings += f"; {suppressed} suppressed"
    return [
        ("Generated", f"{report_text(report.get('generated_at'))} by ProbeBox {report_text(generated.get('version'))} "
                      f"on {report_text(platform.get('system'))} {report_text(platform.get('release'))}"),
        ("Scope", f"roots: {report_text(scope.get('roots'))}; clients: {report_text(scope.get('clients'))}; "
                  f"--no-home: {'yes' if scope.get('no_home') else 'no'}; "
                  f"--no-system: {'yes' if scope.get('no_system') else 'no'}; "
                  f"--no-extensions: {'yes' if scope.get('no_extensions') else 'no'}; --probe-tools: "
                  f"{report_text(scope.get('probe_tools')) or 'not used'}"),
        ("Assets", f"MCP servers {_non_negative_int(summary.get('mcp_servers', 0))}, "
                   f"hooks {_non_negative_int(summary.get('hooks', 0))}, "
                   f"Skills {_non_negative_int(summary.get('skills', 0))}, "
                   f"rule files {_non_negative_int(summary.get('rule_files', 0))}"),
        ("Findings", findings),
    ]


def _hook_table(report: dict[str, Any]) -> list[list[Any]]:
    return [[hook.get("id"), _clients(hook), hook.get("scope"), hook.get("event"), hook.get("matcher"),
             hook.get("type"), _runs(hook), hook.get("rules"), hook.get("source")] for hook in _rows(report, "hooks")]


_HOOK_HEADINGS = ["Hook", "Client", "Scope", "Event", "Matcher", "Type", "Runs", "Rules", "Source"]


def render_markdown(report: dict[str, Any]) -> str:
    """A discovery report as a short Markdown document."""
    out = ["# ProbeBox Discovery Report", ""]
    for label, value in _headings(report):
        out.append(f"- **{label}**: {md_span(value)}")
    out += ["", "> Clues and capability inferences say nothing about intent, and nothing was executed. "
                "An asset that was not scanned is not a safe one.", ""]

    out += ["## MCP servers", "", "| Server | Client | Scope | Transport | Capabilities | Basis | Probed |",
            "|---|---|---|---|---|---|---|"]
    for server in _rows(report, "mcp_servers"):
        probed = (server.get("probed") or {}).get("status") or (
            f"listed {len(server['tools'])} tools" if server.get("tools") else "not probed")
        out.append("| {name} | {client} | {scope} | {transport} | {caps} | {basis} | {probed} |".format(
            name=_md(server.get("id")), client=_md(_clients(server)), scope=_md(server.get("scope")),
            transport=_md(server.get("transport")), caps=_md(server.get("capabilities")),
            basis=_md(server.get("basis_kind")), probed=_md(probed)))
    if not _rows(report, "mcp_servers"):
        out.append("| — | — | — | — | none discovered | — | — |")

    out += ["", "## Instruction assets", "",
            "| Asset | Kind | Client | Scope | Status | Clues | Static evidence | Rules | Shared placements |",
            "|---|---|---|---|---|---|---|---|---|"]
    for asset in _rows(report, "instruction_assets"):
        counts = asset.get("counts") or {}
        rules = sorted(asset.get("rules") or {item["rule_id"] for item in asset.get("findings") or []})
        out.append(("| {source} | {kind} | {client} | {scope} | {status} {reason} | {clue} | {taint} | "
                    "{rules} | {placements} |").format(
            source=_md(asset.get("source")), kind=_md(asset.get("kind")), client=_md(asset.get("client")),
            scope=_md(asset.get("scope")), status=_md(asset.get("status")), reason=_md(asset.get("reason")),
            clue=counts.get("clue", 0), taint=counts.get("static_taint", 0), rules=_md(rules),
            placements=_md(_shared_placements(asset))))
    if not _rows(report, "instruction_assets"):
        out.append("| — | — | — | — | none found | — | — | — | — |")

    if hooks := _hook_table(report):
        out += ["", "## Hooks", "", "| " + " | ".join(_HOOK_HEADINGS) + " |", "|" + "---|" * len(_HOOK_HEADINGS)]
        out += ["| " + " | ".join(_md(cell) for cell in row) + " |" for row in hooks]

    out += ["", "## Findings", ""]
    out += ["None."] if not report.get("findings") else []
    for item in sorted_by_severity(report.get("findings") or []):
        location = item.get("location") or {}
        where = location.get("path") or report_text(item.get("metadata", {}).get("server")) or "—"
        if location.get("start_line"):
            where = f"{where}:{location['start_line']}"
        out.append(f"- **[{md_span(item.get('severity')).upper()}] {md_span(item.get('title'))}** "
                   f"({md_span(item.get('rule_id'))}, {md_span(item.get('source'))}, {md_span(where)}): "
                   f"{md_span(item.get('summary'))}")
        for line in item.get("evidence") or []:
            out.append(f"  - {md_span(line)}")

    if suppressed := sorted_by_severity(_rows(report, "suppressed")):
        out += ["", "## Suppressed findings", ""]
        for item in suppressed:
            why = (item.get("suppression") or {}).get("reason") or "Suppressed"
            where = (item.get("location") or {}).get("path") or "—"
            out.append(f"- **[{md_span(item.get('severity')).upper()}] {md_span(item.get('rule_id'))}** "
                       f"({md_span(where)}): {md_span(item.get('summary'))} *(suppressed: {md_span(why)})*")

    if drift := _drift(report):
        out += ["", "## Baseline drift", ""]
        out += [f"- **{label}**: {md_span(value)}" for label, value in drift]

    coverage = report.get("coverage") or {}
    out += ["", "## Coverage", ""]
    for label, value in (
            ("Source locations", coverage.get("sources")), ("MCP servers by capability basis",
                                                            (coverage.get("mcp_servers") or {}).get("by_basis")),
            ("Instruction assets", {key: value for key, value in (coverage.get("instruction_assets") or {}).items()
                                    if key != "unscanned"}),
            ("Truncated", "yes" if coverage.get("truncated") else "no"),
            ("Findings omitted from the report", coverage.get("findings_omitted", 0))):
        out.append(f"- **{label}**: {md_span(value)}")
    if coverage.get("incomplete", coverage.get("truncated") and not coverage.get("findings_omitted")):
        out += ["", "> The audit did not finish within its limits. What was left out was not examined, and may "
                    "have held a finding; see Not scanned.", ""]
    out += ["", "### Not scanned", ""]
    missed = list(coverage.get("not_scanned") or []) + [
        {"source": item["asset"], "pointer": "", "reason": item["reason"]}
        for item in (coverage.get("instruction_assets") or {}).get("unscanned") or []]
    out += [f"- {_md(item.get('source'))} {_md(item.get('pointer'))}: {md_span(item.get('reason'))}"
            for item in missed] or ["Nothing was left out."]
    out += ["", "## Limitations", ""] + [f"- {md_span(line)}" for line in report.get("limitations") or []]
    return "\n".join(out) + "\n"


# The severity of a finding as the overview and the filters name it, and where a finding comes from: the
# configuration of a client, a Skill, or two assets read together.
_SEVERITIES = (("critical", "Critical"), ("high", "High"), ("medium", "Medium"), ("low", "Low"))
_ORIGINS = (("config", "Configuration", "discover_config"), ("skill", "Skills", "skill_"), ("cross", "Cross-asset", "cross_asset"))


def _origin(finding: dict[str, Any]) -> str:
    """The key of the origin a finding belongs to, as the toolbar's radios carry it."""
    source = str(finding.get("source") or "")
    return next((key for key, _, prefix in _ORIGINS if source.startswith(prefix)), source)


def _row_filters(finding: dict[str, Any]) -> str:
    """The attributes the stylesheet's filters read off a finding's row."""
    return (f' data-severity="{html.escape(report_text(finding.get("severity")))}"'
            f' data-origin="{html.escape(_origin(finding))}"')


def _tile(label: str, value: Any, stats: list[tuple[str, Any]]) -> str:
    """One summary card: a headline count and the smaller counts beside it."""
    pairs = "".join(f"<div><dt>{html.escape(name)}</dt><dd>{html.escape(report_text(count))}</dd></div>"
                    for name, count in stats)
    return (f'<div class="card"><div class="card-label">{html.escape(label)}</div>'
            f'<div class="card-value">{html.escape(report_text(value))}</div><dl class="stats">{pairs}</dl></div>')


def _overview(report: dict[str, Any]) -> str:
    """What the report holds at a glance: findings and assets counted, and the findings by severity as a bar.

    Each segment of the bar is a label for the severity radio of the same name in the findings toolbar,
    so clicking it keeps only the findings of that severity.
    """
    raw_summary = report.get("summary")
    summary = raw_summary if isinstance(raw_summary, Mapping) else {}
    raw_sev = summary.get("findings_by_severity")
    by_severity = raw_sev if isinstance(raw_sev, Mapping) else {}
    counts = {level: _non_negative_int(by_severity.get(level, 0)) for level, _ in _SEVERITIES}
    assets = [(label, _non_negative_int(summary.get(key, 0))) for label, key in (
        ("MCP servers", "mcp_servers"), ("Hooks", "hooks"), ("Skills", "skills"), ("Rule files", "rule_files"),
    )]
    tiles = (
        _tile("Findings", _non_negative_int(summary.get("findings", 0)),
              [(title, counts[level]) for level, title in _SEVERITIES]
              + [("Suppressed", _non_negative_int(summary.get("suppressed_findings", 0)))])
        + _tile("Assets", sum(count for _, count in assets), assets)
    )
    segments = "".join(
        f'<label class="seg-{level}" for="sev-{level}" style="flex-grow:{counts[level]}"'
        f' title="{title} {counts[level]}"></label>'
        for level, title in _SEVERITIES if counts[level]
    )
    legend = "".join(f'<span class="lg seg-{level}">{title} {counts[level]}</span>' for level, title in _SEVERITIES)
    return (
        f'<div class="cards">{tiles}</div>'
        '<section class="risk" aria-label="Findings by severity"><div class="risk-row">'
        '<span class="risk-label">Findings</span>'
        f'<div class="risk-bar">{segments}</div><div class="risk-legend">{legend}</div></div></section>'
    )


def _toolbar(findings: list[dict[str, Any]], *, has_suppressed: bool = False) -> str:
    """The two filters of the findings: by severity, and by where a finding comes from. An origin is
    offered only where the report holds a finding of it."""
    severities = "".join(
        f'<label class="chip"><input type="radio" name="severity" id="sev-{level}">{title}</label>'
        for level, title in _SEVERITIES
    )
    present = {_origin(finding) for finding in findings}
    origins = "".join(
        f'<label class="chip"><input type="radio" name="source" id="src-{key}">{title}</label>'
        for key, title, _ in _ORIGINS if key in present
    )
    hint = '<span class="filter-hint">Applies to Findings and Suppressed findings.</span>' if has_suppressed else ""
    return (
        '<div class="toolbar" role="group" aria-label="Filter findings">'
        '<span class="filter-group"><span class="filter-label">Severity</span>'
        '<label class="chip"><input type="radio" name="severity" id="sev-all" checked>All</label>'
        f"{severities}</span>"
        '<span class="filter-group"><span class="filter-label">From</span>'
        '<label class="chip"><input type="radio" name="source" id="src-all" checked>All</label>'
        f"{origins}</span>"
        f"{hint}</div>"
    )


def _table(headings: list[str], rows: list[list[str]], filters: list[str] | None = None) -> str:
    head = "".join(f"<th>{html.escape(item)}</th>" for item in headings)
    if filters is None:
        body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    else:
        body = "".join(f"<tr{attributes}>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>"
                       for row, attributes in zip(rows, filters, strict=True))
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _cell(value: Any, code: bool = False) -> str:
    text = html.escape(report_text(value))
    return f"<code>{text}</code>" if code else text


def render_html(report: dict[str, Any]) -> str:
    """A discovery report as one offline HTML document; the caller wraps it with the stylesheet."""
    from probebox.html_report import _severity_badge

    parts = ["<h1>ProbeBox Discovery Report</h1>"]
    parts.append('<div class="meta page-meta">' + " | ".join(
        f"{html.escape(label)}: {html.escape(value)}" for label, value in _headings(report)) + "</div>")
    parts.append('<div class="warn-box">Clues and capability inferences say nothing about intent, and nothing was '
                 "executed. An asset that was not scanned is not a safe one.</div>")
    parts.append(_overview(report))

    parts.append("<h2>MCP servers</h2>")
    servers = _rows(report, "mcp_servers")
    parts.append(_table(
        ["Server", "Client", "Scope", "Transport", "Capabilities", "Basis", "Probed"],
        [[_cell(server.get("id"), True), _cell(_clients(server)), _cell(server.get("scope")),
          _cell(server.get("transport")), _cell(server.get("capabilities")), _cell(server.get("basis_kind")),
          _cell((server.get("probed") or {}).get("status") or
                ("listed tools" if server.get("tools") else "not probed"))] for server in servers]
        or [[_cell("none discovered"), "", "", "", "", "", ""]]))

    parts.append("<h2>Instruction assets</h2>")
    parts.append(_table(
        ["Asset", "Kind", "Client", "Scope", "Status", "Clues", "Static evidence", "Rules", "Shared placements"],
        [[_cell(asset.get("source"), True), _cell(asset.get("kind")), _cell(asset.get("client")),
          _cell(asset.get("scope")),
          _cell(asset.get("status")) + (f" ({html.escape(report_text(asset.get('reason')))})" if asset.get("reason") else ""),
          _cell((asset.get("counts") or {}).get("clue", 0)), _cell((asset.get("counts") or {}).get("static_taint", 0)),
          _cell(sorted(asset.get("rules") or {item["rule_id"] for item in asset.get("findings") or []})),
          _cell(_shared_placements(asset) or "—")]
         for asset in _rows(report, "instruction_assets")]
        or [[_cell("none found"), "", "", "", "", "", "", "", ""]]))

    if hooks := _hook_table(report):
        parts.append("<h2>Hooks</h2>")
        parts.append(_table(_HOOK_HEADINGS, [[_cell(cell, index in (0, 8)) for index, cell in enumerate(row)]
                                              for row in hooks]))

    findings = sorted_by_severity(report.get("findings") or [])
    suppressed = sorted_by_severity(_rows(report, "suppressed"))
    parts.append("<h2>Findings</h2>")
    if findings or suppressed:
        parts.append(_toolbar([*findings, *suppressed], has_suppressed=bool(suppressed)))
    rows = []
    for item in findings:
        location = item.get("location") or {}
        where = location.get("path") or report_text((item.get("metadata") or {}).get("server"))
        if location.get("start_line"):
            where = f"{where}:{location['start_line']}"
        rows.append([_severity_badge(item.get("severity")),
                     f"<strong>{html.escape(report_text(item.get('title')))}</strong>"
                     f"<div class='meta'>{html.escape(report_text(item.get('summary')))}</div>"
                     + "".join(f"<div class='meta'>{html.escape(report_text(line))}</div>" for line in item.get("evidence") or []),
                     _cell(item.get("rule_id"), True), _cell(item.get("source")), _cell(where, True)])
    parts.append(_table(["Severity", "Finding", "Rule", "Source", "Where"], rows or [[_cell("none"), "", "", "", ""]],
                        [_row_filters(item) for item in findings] or None))

    if suppressed:
        parts.append("<h2>Suppressed findings</h2>")
        parts.append(_table(
            ["Severity", "Rule", "Finding", "Where", "Suppressed by"],
            [[_severity_badge(item.get("severity")), _cell(item.get("rule_id"), True),
              html.escape(report_text(item.get("summary"))), _cell((item.get("location") or {}).get("path"), True),
              html.escape(report_text((item.get("suppression") or {}).get("reason") or "Suppressed"))]
             for item in suppressed],
            [_row_filters(item) for item in suppressed]))

    if drift := _drift(report):
        parts.append("<h2>Baseline drift</h2>")
        parts.append('<div class="meta">' + " | ".join(
            f"{html.escape(label)}: {html.escape(value)}" for label, value in drift) + "</div>")

    coverage = report.get("coverage") or {}
    parts.append("<h2>Coverage</h2>")
    parts.append('<div class="meta">' + " | ".join(
        f"{html.escape(label)}: {html.escape(report_text(value))}" for label, value in (
            ("Source locations", coverage.get("sources")),
            ("MCP servers by capability basis", (coverage.get("mcp_servers") or {}).get("by_basis")),
            ("Instruction assets", {key: value for key, value in (coverage.get("instruction_assets") or {}).items()
                                    if key != "unscanned"}),
            ("Truncated", "yes" if coverage.get("truncated") else "no"),
            ("Findings omitted from the report", coverage.get("findings_omitted", 0)))) + "</div>")
    if coverage.get("incomplete", coverage.get("truncated") and not coverage.get("findings_omitted")):
        parts.append('<div class="warn-box">The audit did not finish within its limits. What was left out was not '
                     "examined, and may have held a finding; see Not scanned.</div>")
    parts.append("<h3>Not scanned</h3>")
    missed = list(coverage.get("not_scanned") or []) + [
        {"source": item["asset"], "pointer": "", "reason": item["reason"]}
        for item in (coverage.get("instruction_assets") or {}).get("unscanned") or []]
    parts.append("<ul>" + "".join(
        f"<li>{_cell(item.get('source'), True)} {_cell(item.get('pointer'))}: {html.escape(report_text(item.get('reason')))}</li>"
        for item in missed) + "</ul>" if missed else "<div class='meta'>Nothing was left out.</div>")
    parts.append("<h2>Limitations</h2><ul>" + "".join(
        f"<li>{html.escape(report_text(line))}</li>" for line in report.get("limitations") or []) + "</ul>")
    return "\n".join(parts)

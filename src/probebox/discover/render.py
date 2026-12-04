"""Markdown, HTML and SARIF views of a discovery report.

Every value in a report is already sanitized, and every view escapes it again on the way out:
the same text may end up in a terminal, in a browser and in a code scanner, and none of those
should ever receive markup from a configuration file.
"""

from __future__ import annotations

import html
import re
from collections import Counter
from typing import Any
from urllib.parse import quote

from probebox.discover import cross_asset, servers

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
# What Markdown gives a meaning to, inside text as well as at the start of a line.
_MARKDOWN = re.compile(r"[`*_\[\]!|<>&\\~]")
# Invisible and directional characters, and every control character: none has a place in a report.
_FORMAT = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return ", ".join(_text(item) for item in value)
    if isinstance(value, dict):
        return ", ".join(f"{key}: {_text(item)}" for key, item in sorted(value.items()))
    return str(value)


def _md_span(value: Any) -> str:
    """Markdown text that is only text: every character Markdown or HTML could read as markup is
    escaped, control and invisible characters are removed, and newlines are collapsed so untrusted
    text cannot break out of a list item or heading."""
    text = re.sub(r"[\r\n]+", " ", _CONTROL.sub("", _FORMAT.sub("", _text(value))))
    return _MARKDOWN.sub(lambda match: "\\" + match.group(0), html.escape(text, quote=False)) or "—"


def _md(value: Any) -> str:
    """Markdown table-cell text: the same, on one line."""
    return re.sub(r"\s+", " ", _md_span(value)) or "—"


def _rows(report: dict[str, Any], key: str) -> list[dict[str, Any]]:
    return [item for item in report.get(key) or [] if isinstance(item, dict)]


def _shared_placements(asset: dict[str, Any]) -> str:
    return "; ".join(
        f"{placement['client']} ({placement['scope']}, {placement['root']}): "
        f"{_text(placement['capabilities']) or '—'}"
        for placement in asset.get("placements", ())
    )


def _sorted_findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    return sorted(report.get("findings") or [], key=lambda item: (_ORDER.get(item.get("severity"), 9), item["rule_id"]))


def _headings(report: dict[str, Any]) -> list[tuple[str, str]]:
    summary = report.get("summary") or {}
    by_severity = summary.get("findings_by_severity") or {}
    generated = report.get("generated_by") or {}
    platform = report.get("platform") or {}
    scope = report.get("scope") or {}
    return [
        ("Generated", f"{_text(report.get('generated_at'))} by ProbeBox {_text(generated.get('version'))} "
                      f"on {_text(platform.get('system'))} {_text(platform.get('release'))}"),
        ("Scope", f"roots: {_text(scope.get('roots'))}; clients: {_text(scope.get('clients'))}; "
                  f"--no-home: {'yes' if scope.get('no_home') else 'no'}; --probe-tools: "
                  f"{_text(scope.get('probe_tools')) or 'not used'}"),
        ("Assets", f"MCP servers {summary.get('mcp_servers', 0)}, Skills {summary.get('skills', 0)}, "
                   f"rule files {summary.get('rule_files', 0)}"),
        ("Findings", f"{summary.get('findings', 0)}: "
                     + ", ".join(f"{level} {by_severity.get(level, 0)}" for level in ("critical", "high", "medium", "low"))),
    ]


def render_markdown(report: dict[str, Any]) -> str:
    """A discovery report as a short Markdown document."""
    out = ["# ProbeBox Discovery Report", ""]
    for label, value in _headings(report):
        out.append(f"- **{label}**: {_md_span(value)}")
    out += ["", "> Clues and capability inferences say nothing about intent, and nothing was executed. "
                "An asset that was not scanned is not a safe one.", ""]

    out += ["## MCP servers", "", "| Server | Client | Scope | Transport | Capabilities | Basis | Probed |",
            "|---|---|---|---|---|---|---|"]
    for server in _rows(report, "mcp_servers"):
        probed = (server.get("probed") or {}).get("status") or (
            f"listed {len(server['tools'])} tools" if server.get("tools") else "not probed")
        out.append("| {name} | {client} | {scope} | {transport} | {caps} | {basis} | {probed} |".format(
            name=_md(server.get("id")), client=_md(server.get("client")), scope=_md(server.get("scope")),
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

    out += ["", "## Findings", ""]
    if not report.get("findings"):
        out.append("None.")
    for item in _sorted_findings(report):
        location = item.get("location") or {}
        where = location.get("path") or _text(item.get("metadata", {}).get("server")) or "—"
        if location.get("start_line"):
            where = f"{where}:{location['start_line']}"
        out.append(f"- **[{_md_span(item.get('severity')).upper()}] {_md_span(item.get('title'))}** "
                   f"({_md_span(item.get('rule_id'))}, {_md_span(item.get('source'))}, {_md_span(where)}): "
                   f"{_md_span(item.get('summary'))}")
        for line in item.get("evidence") or []:
            out.append(f"  - {_md_span(line)}")

    coverage = report.get("coverage") or {}
    out += ["", "## Coverage", ""]
    for label, value in (
            ("Source locations", coverage.get("sources")), ("MCP servers by capability basis",
                                                            (coverage.get("mcp_servers") or {}).get("by_basis")),
            ("Instruction assets", {key: value for key, value in (coverage.get("instruction_assets") or {}).items()
                                    if key != "unscanned"}),
            ("Truncated", "yes" if coverage.get("truncated") else "no"),
            ("Findings omitted from the report", coverage.get("findings_omitted", 0))):
        out.append(f"- **{label}**: {_md_span(value)}")
    if coverage.get("incomplete", coverage.get("truncated") and not coverage.get("findings_omitted")):
        out += ["", "> The audit did not finish within its limits. What was left out was not examined, and may "
                    "have held a finding; see Not scanned.", ""]
    out += ["", "### Not scanned", ""]
    missed = list(coverage.get("not_scanned") or []) + [
        {"source": item["asset"], "pointer": "", "reason": item["reason"]}
        for item in (coverage.get("instruction_assets") or {}).get("unscanned") or []]
    out += [f"- {_md(item.get('source'))} {_md(item.get('pointer'))}: {_md_span(item.get('reason'))}"
            for item in missed] or ["Nothing was left out."]
    out += ["", "## Limitations", ""] + [f"- {_md_span(line)}" for line in report.get("limitations") or []]
    return "\n".join(out) + "\n"


def _table(headings: list[str], rows: list[list[str]]) -> str:
    head = "".join(f"<th>{html.escape(item)}</th>" for item in headings)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _cell(value: Any, code: bool = False) -> str:
    text = html.escape(_text(value))
    return f"<code>{text}</code>" if code else text


def render_html(report: dict[str, Any]) -> str:
    """A discovery report as one offline HTML document; the caller wraps it with the stylesheet."""
    from probebox.html_report import _severity_badge

    parts = ["<h1>ProbeBox Discovery Report</h1>"]
    parts.append('<div class="meta">' + " | ".join(
        f"{html.escape(label)}: {html.escape(value)}" for label, value in _headings(report)) + "</div>")
    parts.append('<div class="warn-box">Clues and capability inferences say nothing about intent, and nothing was '
                 "executed. An asset that was not scanned is not a safe one.</div>")

    parts.append("<h2>MCP servers</h2>")
    servers = _rows(report, "mcp_servers")
    parts.append(_table(
        ["Server", "Client", "Scope", "Transport", "Capabilities", "Basis", "Probed"],
        [[_cell(server.get("id"), True), _cell(server.get("client")), _cell(server.get("scope")),
          _cell(server.get("transport")), _cell(server.get("capabilities")), _cell(server.get("basis_kind")),
          _cell((server.get("probed") or {}).get("status") or
                ("listed tools" if server.get("tools") else "not probed"))] for server in servers]
        or [[_cell("none discovered"), "", "", "", "", "", ""]]))

    parts.append("<h2>Instruction assets</h2>")
    parts.append(_table(
        ["Asset", "Kind", "Client", "Scope", "Status", "Clues", "Static evidence", "Rules", "Shared placements"],
        [[_cell(asset.get("source"), True), _cell(asset.get("kind")), _cell(asset.get("client")),
          _cell(asset.get("scope")),
          _cell(asset.get("status")) + (f" ({html.escape(_text(asset.get('reason')))})" if asset.get("reason") else ""),
          _cell((asset.get("counts") or {}).get("clue", 0)), _cell((asset.get("counts") or {}).get("static_taint", 0)),
          _cell(sorted(asset.get("rules") or {item["rule_id"] for item in asset.get("findings") or []})),
          _cell(_shared_placements(asset) or "—")]
         for asset in _rows(report, "instruction_assets")]
        or [[_cell("none found"), "", "", "", "", "", "", "", ""]]))

    parts.append("<h2>Findings</h2>")
    rows = []
    for item in _sorted_findings(report):
        location = item.get("location") or {}
        where = location.get("path") or _text((item.get("metadata") or {}).get("server"))
        if location.get("start_line"):
            where = f"{where}:{location['start_line']}"
        rows.append([_severity_badge(item.get("severity")),
                     f"<strong>{html.escape(_text(item.get('title')))}</strong>"
                     f"<div class='meta'>{html.escape(_text(item.get('summary')))}</div>"
                     + "".join(f"<div class='meta'>{html.escape(_text(line))}</div>" for line in item.get("evidence") or []),
                     _cell(item.get("rule_id"), True), _cell(item.get("source")), _cell(where, True)])
    parts.append(_table(["Severity", "Finding", "Rule", "Source", "Where"], rows or [[_cell("none"), "", "", "", ""]]))

    coverage = report.get("coverage") or {}
    parts.append("<h2>Coverage</h2>")
    parts.append('<div class="meta">' + " | ".join(
        f"{html.escape(label)}: {html.escape(_text(value))}" for label, value in (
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
        f"<li>{_cell(item.get('source'), True)} {_cell(item.get('pointer'))}: {html.escape(_text(item.get('reason')))}</li>"
        for item in missed) + "</ul>" if missed else "<div class='meta'>Nothing was left out.</div>")
    parts.append("<h2>Limitations</h2><ul>" + "".join(
        f"<li>{html.escape(_text(line))}</li>" for line in report.get("limitations") or []) + "</ul>")
    return "\n".join(parts)


def _rule_metadata(rule_id: str, item: dict[str, Any]) -> dict[str, Any]:
    """What a rule says about itself: the same for every result of the rule, whichever result is
    met first. Rules whose description is fixed take it from there; the others have one title."""
    from probebox.sarif import _security_score

    fixed = {**servers.RULES, **cross_asset.RULES}.get(rule_id)
    if fixed is not None:
        title, description, severity = fixed
    else:
        title, description, severity = str(item.get("title")), "", item.get("severity")
    return {
        "id": rule_id, "name": rule_id, "shortDescription": {"text": title},
        "properties": {"security-severity": _security_score(severity)},
        **({"help": {"text": description}} if description else {}),
    }


def discover_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """A discovery report as a SARIF 2.1.0 log with one result per finding it holds. The run's
    properties say how many were produced in all, which a gate goes by."""
    # Imported here: the SARIF module calls into this one for discovery reports.
    from probebox import __version__
    from probebox.sarif import (
        PROBEBOX_REPO_URL,
        SARIF_SCHEMA_URL,
        SARIF_VERSION,
        _sarif_level,
    )

    results: list[dict[str, Any]] = []
    rules: dict[str, dict[str, Any]] = {}
    for item in _sorted_findings(report):
        location = item.get("location") or {}
        metadata = item.get("metadata") or {}
        if location.get("kind") == "file":
            uri, region, logical = quote(str(location.get("path") or ""), safe="/"), location, None
        else:
            # A configuration file: the position within it is by index, not by line.
            uri = quote(str(location.get("path") or ""), safe="/$")
            region, logical = {}, {"fullyQualifiedName": _text(metadata.get("pointer")) or "file", "kind": "resource"}
        physical: dict[str, Any] = {"artifactLocation": {"uri": uri}}
        if region.get("start_line"):
            physical["region"] = {"startLine": region["start_line"], "endLine": region.get("end_line")}
        place: dict[str, Any] = {"physicalLocation": physical}
        if logical:
            place["logicalLocations"] = [logical]
        rule_id = str(item["rule_id"])
        rules.setdefault(rule_id, _rule_metadata(rule_id, item))
        results.append({
            "ruleId": rule_id, "level": _sarif_level(item.get("severity")),
            "message": {"text": _text(item.get("summary"))},
            "partialFingerprints": {"probebox/v1": str(item.get("finding_id"))},
            "locations": [place],
            "properties": {"source": item.get("source"), "evidence_level": item.get("evidence_level"),
                           "evidence": list(item.get("evidence") or []), "detail": metadata},
        })
    counts = Counter(item.get("severity") for item in report.get("findings") or [])
    every = (report.get("summary") or {}).get("findings_by_severity") or {}
    return {
        "$schema": SARIF_SCHEMA_URL, "version": SARIF_VERSION,
        "runs": [{
            "tool": {"driver": {"name": "ProbeBox", "version": __version__, "informationUri": PROBEBOX_REPO_URL,
                                "rules": [rules[rule_id] for rule_id in sorted(rules)]}},
            "results": results,
            "properties": {"report_type": report.get("report_type"), "scope": report.get("scope"),
                           "summary": report.get("summary"),
                           "resultsBySeverity": {level: counts.get(level, 0) for level in _ORDER},
                           "findingsBySeverity": {level: every.get(level, 0) for level in _ORDER},
                           "coverage": report.get("coverage"), "limitations": list(report.get("limitations") or [])},
        }],
    }

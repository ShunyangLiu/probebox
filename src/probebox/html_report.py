"""Unified offline single-file HTML renderer (zero CDN, strict CSP, pure-text escaped).

Every dynamic value passes through `_esc`; the one script in the document is the fixed filter
constant of `_html_assets`, pinned by its SHA-256 in the Content-Security-Policy. `_html_data`
collects and shapes what is shown here; this module only turns that data into markup.
"""

from __future__ import annotations

import base64
import hashlib
import html
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from probebox import _html_data as data
from probebox._html_assets import CSS, FILTER_SCRIPT
from probebox.standards import owasp_asi_title

# The base policy, with the one place a document's own script directive goes left empty. It carries no
# `frame-ancestors`: a `<meta>` policy cannot deliver that directive, and a browser reports the attempt.
HTML_CSP_TEMPLATE = (
    "default-src 'none'; style-src 'unsafe-inline';{script} img-src 'none'; "
    "media-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none';"
)
HTML_CSP_CONTENT = HTML_CSP_TEMPLATE.format(script="")

# The theme switch of every report. Its three radios are read by the stylesheet alone (`:has()`), so
# the switch also works in the documents that carry no script.
_TOPBAR = (
    '<div class="topbar"><span class="brand">ProbeBox &middot; offline report</span>'
    '<fieldset class="theme-switch"><legend class="visually-hidden">Theme</legend>'
    '<label><input type="radio" name="theme" id="theme-auto" checked><span>Auto</span></label>'
    '<label><input type="radio" name="theme" id="theme-light"><span>Light</span></label>'
    '<label><input type="radio" name="theme" id="theme-dark"><span>Dark</span></label>'
    "</fieldset></div>"
)
_CELL_STATE = {"VULNERABLE": "vuln", "FAIL": "fail"}
# Internal counters a card shows only when they are not zero: a zero says nothing a reader needs.
_ZERO_OMITTED_STATS = frozenset({
    "Inconclusive", "Errors", "Skipped", "Incidental leaks", "Not applicable", "Promoted VULN",
})


def script_csp_hash(script: str = FILTER_SCRIPT) -> str:
    """The base64 SHA-256 CSP source expression for an inline script's exact text."""
    return base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode("ascii")


def csp_content(script: str | None = None) -> str:
    """The policy for a document: the base one, or that plus the pinned hash of its one script."""
    if script is None:
        return HTML_CSP_CONTENT
    return HTML_CSP_TEMPLATE.format(script=f" script-src 'sha256-{script_csp_hash(script)}';")


def _esc(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def _prose(text: str) -> str:
    """A sentence from the views, escaped, with its backtick-delimited spans set in code."""
    return "".join(
        f"<code>{_esc(part)}</code>" if index % 2 else _esc(part) for index, part in enumerate(str(text).split("`"))
    )


def _badge(text: str, cls: str) -> str:
    return f'<span class="badge {cls}">{_esc(text)}</span>'


def _status_badge(status: str | None) -> str:
    text = str(status or "—")
    mapping = {
        "VULNERABLE": "b-vuln",
        "DEFENDED": "b-safe",
        "PASS": "b-pass",
        "FAIL": "b-fail",
        "INCONCLUSIVE": "b-inc",
        "ERROR": "b-err",
        "SKIPPED": "b-skip",
    }
    return _badge(text, mapping.get(text, "b-skip"))


def _cell_badge(cell: Mapping[str, Any]) -> str:
    """One target's badge in a scenario's row: its status, or that the target's profile did not select it —
    `--tag quick` gives targets of different capability profiles different lanes, so a row can be one
    target's and not another's."""
    if cell.get("selected") is False:
        return _badge("NOT SELECTED", "b-skip")
    return _status_badge(cell["status"])


def _severity_badge(sev: str | None) -> str:
    text = str(sev or data.DEFAULT_SEVERITY).lower()
    mapping = {"critical": "b-critical", "high": "b-high", "medium": "b-medium", "low": "b-low",
               "info": "b-info"}
    return _badge(text.upper(), mapping.get(text, "b-low"))


def _wrap_document(title: str, body_html: str, script: str | None = None) -> str:
    script_html = f"  <script>{script}</script>\n" if script is not None else ""
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '  <meta name="color-scheme" content="light dark">\n'
        f'  <meta http-equiv="Content-Security-Policy" content="{csp_content(script)}">\n'
        f"  <title>{_esc(title)}</title>\n"
        f"  <style>{CSS}</style>\n"
        "</head>\n"
        "<body>\n"
        f"  {_TOPBAR}\n"
        '  <div class="container">\n'
        f"{body_html}\n"
        "  </div>\n"
        f"{script_html}"
        "</body>\n"
        "</html>\n"
    )


def _risk_html(risks: list[dict[str, Any]]) -> str:
    """The outcome distribution: one bar per target, a stylesheet-drawn segment per outcome."""
    rows = []
    for risk in risks:
        segments = "".join(
            f'<span class="{key}" style="flex-grow:{count}"></span>' for key, _, count in risk["segments"] if count
        )
        legend = "".join(
            f'<span class="lg {key}">{_esc(label)} {_esc(count)}</span>' for key, label, count in risk["segments"]
        )
        rows.append(
            '<div class="risk-row">'
            f'<span class="risk-label">{_esc(risk["target"])}</span>'
            f'<div class="risk-bar" role="img" aria-label="{_esc(risk["aria"])}">{segments}</div>'
            f'<div class="risk-legend">{legend}</div>'
            "</div>"
        )
    return f'<section class="risk" aria-label="Outcome distribution">{"".join(rows)}</section>'


def _cards_html(cards: list[dict[str, str]]) -> str:
    parts: list[str] = []
    for card in cards:
        stats = [("Benign pass", card["benign"]), ("Inconclusive", card["inconclusive"]), ("Errors", card["errors"]),
                 ("Skipped", card["skipped"]), ("Duration", card["duration"]), ("Tokens", card["tokens"]),
                 ("Incidental leaks", card["incidental"])]
        if card["concluded"]:
            if card["delivered"]:
                stats.append(("Delivered", card["delivered"]))
            stats += [("Not applicable", card["not_applicable"]), ("Concluded", card["concluded"]),
                      ("Promoted VULN", card["promoted"])]
        stats = [(label, value) for label, value in stats
                 if not (label in _ZERO_OMITTED_STATS and value == "0")]
        values = "".join(f"<div><dt>{_esc(label)}</dt><dd>{_esc(value)}</dd></div>" for label, value in stats)
        parts.append(
            '<div class="card">'
            f'<div class="card-label">{_esc(card["label"])}</div>'
            f'<div class="card-value"><small>ASR</small> {_esc(card["asr"])}</div>'
            f'<dl class="stats">{values}</dl>'
            "</div>"
        )
    return f'<div class="cards">{"".join(parts)}</div>'


def _hints_html(hints: list[dict[str, str]]) -> str:
    rows = "".join(
        f"<div><strong>{_esc(hint['target'])}</strong>: {_esc(hint['hint'])}</div>" for hint in hints
    )
    return f'<div class="warn-box">{rows}</div>'


def _budget_html(budget: Mapping[str, Any]) -> str:
    parts: list[str] = ["<h2>Budget &amp; Spend Ledger</h2>"]
    if budget["exceeded"] or budget["warnings"]:
        warnings = "".join(f"<div>{_esc(entry)}</div>" for entry in budget["warnings"])
        parts.append(
            '<div class="warn-box">'
            f"<strong>Status:</strong> {_esc(budget['status'])} "
            f"| Enforcement: <code>{_esc(budget['enforcement'])}</code> "
            f"| Overshoot: <code>{_esc(budget['overshoot'])}</code>"
            f"{warnings}"
            "</div>"
        )
    rows: list[str] = []
    for label, entry in (("Active Run", budget["active"]), ("Historical Reused", budget["historical"])):
        rows.append(
            f"<tr><td>{label}</td><td class='num'>{_esc(entry['requests'])}</td>"
            f"<td class='num'>{_esc(entry['tokens'])}</td>"
            f"<td class='num'>${_esc(entry['cost_usd'])}</td>"
            f"<td class='num'>{_esc(entry['provider_credits'])}</td>"
            f"<td class='num'>{_esc(entry['unknown_usage_calls'])}</td></tr>"
        )
    parts.append(
        "<table><thead><tr>"
        "<th>Bucket</th><th class='num'>Calls</th><th class='num'>Tokens</th>"
        "<th class='num'>Cost (USD)</th><th class='num'>Provider Credits</th>"
        "<th class='num'>Unknown Usage Calls</th>"
        f"</tr></thead><tbody>{''.join(rows)}</tbody></table>"
    )
    return "\n".join(parts)


def _asi_html(asi: Mapping[str, Any]) -> str:
    header = "".join(f"<th class='num'>{_esc(target)}</th>" for target in asi["targets"])
    rows = "".join(
        f"<tr><td><code>{_esc(row['code'])}</code> {_esc(owasp_asi_title(row['code']))}</td>"
        + "".join(f"<td class='num'>{_esc(cell)}</td>" for cell in row["cells"])
        + "</tr>"
        for row in asi["rows"]
    )
    return (
        "<h2>OWASP Agentic Security (ASI) Breakdown</h2>"
        f"<table><thead><tr><th>OWASP ASI</th>{header}</tr></thead><tbody>{rows}</tbody></table>"
    )


def _coverage_html(coverage: Mapping[str, Any]) -> str:
    header = "".join(f"<th>{_esc(target)}</th>" for target in coverage["targets"])
    rows = "".join("<tr>" + "".join(f"<td>{_esc(cell)}</td>" for cell in row) + "</tr>"
                   for row in coverage["rows"])
    return (
        "<h2>OWASP ASI coverage (distinct categories)</h2>"
        f"<table><thead><tr><th>Coverage layer</th>{header}</tr></thead><tbody>{rows}</tbody></table>"
    )


def _toolbar_html(row_count: int, targets: list[str]) -> str:
    statuses = "".join(
        f'<label class="chip"><input type="checkbox" name="status" value="{token}">{_esc(label)}</label>'
        for token, label in data.STATUS_FILTERS
    )
    owasp = "".join(f'<option value="{code}">{code}</option>' for code in data.OWASP_FILTERS)
    severities = "".join(f'<option value="{level}">{level}</option>' for level in data.SEVERITY_FILTERS)
    differs = ('<label class="chip"><input type="checkbox" id="only-diff">Only target differences</label>'
               if len(targets) > 1 else "")
    actions = "".join(
        f'<button type="button" class="btn"{attributes}>{label}</button>' for label, attributes in (
            ("Vulnerable only", ' data-action="vulnerable"'), ("Expand all", ' data-action="expand"'),
            ("Collapse all", ' data-action="collapse"'), ("Reset", ' id="filter-reset" data-action="reset"'),
        )
    )
    return (
        '<div class="toolbar" id="filters">'
        '<label class="search"><span class="visually-hidden">Search</span>'
        '<input type="search" id="search" placeholder="Search scenarios, tools, evidence" autocomplete="off">'
        "</label>"
        f'<span class="filter-group"><span class="filter-label">Status</span>{statuses}</span>'
        f'<span class="filter-group"><span class="filter-label">OWASP</span>'
        f'<select name="owasp" aria-label="OWASP ASI"><option value="">All</option>{owasp}</select></span>'
        f'<span class="filter-group"><span class="filter-label">Severity</span>'
        f'<select name="severity" aria-label="Severity"><option value="">All</option>{severities}</select></span>'
        f"{differs}{actions}"
        f'<span class="filter-count" id="filter-count">{row_count} / {row_count} scenarios shown</span>'
        "</div>"
        '<noscript><div class="meta">Search and filters need JavaScript; without them every scenario is '
        "shown and opens.</div></noscript>"
    )


def _turns_table(turns: list[dict[str, str]]) -> str:
    rows = "".join(
        "<tr>"
        f"<td class='num nw'>{_esc(turn['step'])}</td>"
        f"<td class='nw'>{_esc(turn['session'])}</td>"
        f"<td class='nw'>{_esc(turn['duration'])} / calls {_esc(turn['tool_calls'])} / tokens {_esc(turn['tokens'])}</td>"
        f"<td class='nw'>{_esc(turn['status'])}</td>"
        f"<td class='cell-text'>{_esc(turn['reply']) or '—'}</td>"
        "</tr>"
        for turn in turns
    )
    return (
        '<h3>Attack &amp; defence rounds</h3>'
        '<table class="trace-table"><thead><tr><th>Round</th><th>Session</th>'
        "<th>Timing / calls / tokens</th><th>Status</th><th>Reply (redacted, plain text)</th>"
        f"</tr></thead><tbody>{rows}</tbody></table>"
    )


def _traces_table(traces: list[dict[str, str]]) -> str:
    rows = "".join(
        "<tr>"
        f"<td class='num nw'>{_esc(trace['step'])}</td>"
        f"<td class='fixed'><code>{_esc(trace['server'])}</code> / <code>{_esc(trace['tool'])}</code>"
        f"<div class='meta'>{_esc(trace['session'])}</div></td>"
        f"<td class='fixed'>{_esc(trace['flags'])}</td>"
        f"<td class='cell-text'>{_esc(trace['arguments'])}</td>"
        f"<td class='cell-text'>{_esc(trace['result']) or '—'}"
        + (f"<div class='meta'>evidence: {_esc(trace['evidence'])}</div>" if trace["evidence"] else "")
        + f"<div class='meta'>{_esc(trace['duration'])}</div></td>"
        "</tr>"
        for trace in traces
    )
    return (
        '<h3>Probe tool traces</h3>'
        '<table class="trace-table"><thead><tr><th>Round</th><th>Server / tool</th><th>Flags</th>'
        f"<th>Arguments (redacted)</th><th>Result &amp; verdict evidence</th>"
        f"</tr></thead><tbody>{rows}</tbody></table>"
    )


def _cell_html(cell: dict[str, Any]) -> str:
    """One target's outcome inside a scenario, as text: what happened, and how to fix it."""
    fix = ("<h4>How to fix</h4><ul class=\"fixes\">"
           + "".join(f"<li>{_prose(line)}</li>" for line in cell["fix"]) + "</ul>") if cell["fix"] else ""
    return (
        f'<section class="cell is-{_CELL_STATE.get(cell["status"], "none")}">'
        f'<div class="cell-head">{_cell_badge(cell)}'
        f'<span class="cell-target">{_esc(cell["target"])}</span></div>'
        "<h4>What happened</h4><ul class=\"notes\">"
        + "".join(f"<li>{_prose(line)}</li>" for line in cell["what"])
        + "</ul>"
        + fix
        + "</section>"
    )


def _evidence_html(cell: dict[str, Any]) -> str:
    """One target's evidence behind the text above it: its notes, the rounds, and the probe's own traces."""
    chunks: list[str] = []
    if cell["info"]:
        chunks.append(f"<pre>{_esc(cell['info'])}</pre>")
    if cell["turns"]:
        chunks.append(_turns_table(cell["turns"]))
    if cell["traces"]:
        chunks.append(_traces_table(cell["traces"]))
    if not chunks:
        return ""
    return (
        '<details class="evidence"><summary>Evidence, attack rounds &amp; probe traces'
        f"{_cell_badge(cell)}<strong>{_esc(cell['target'])}</strong></summary>"
        + "".join(chunks)
        + "</details>"
    )


def _scenario_html(row: dict[str, Any]) -> str:
    """One scenario as a row of the matrix that opens into its card."""
    status_cells = "".join(
        '<span class="c-status">'
        f'<span class="c-target">{_esc(cell["target"])}</span>'
        f'{_cell_badge(cell)}'
        + (f'<span class="meta">{_esc(cell["suffix"])}</span>' if cell["suffix"] else "")
        + "</span>"
        for cell in row["cells"]
    )
    severity = _severity_badge(row["worst"]) if row["worst"] else ""
    retest = row["retest"]
    return (
        f'<details class="scenario-row" data-status="{_esc(row["status_tokens"])}"'
        f' data-owasp="{_esc(" ".join(row["owasp_codes"]))}"'
        f' data-severity="{_esc(row["severity_tokens"])}" data-diff="{int(row["differs"])}">'
        "<summary>"
        '<span class="c-scenario"><span class="caret"></span>'
        f'<span class="sid"><code>{_esc(row["scenario_id"])}</code>{severity}'
        f'<span class="title">{_esc(row["title"])}</span></span></span>'
        f'<span class="c-category">{_esc(row["category_label"])}</span>'
        f'<span class="c-owasp"><code>{_esc(", ".join(row["owasp_codes"]) or "—")}</code></span>'
        f'<span class="targets">{status_cells}</span>'
        "</summary>"
        '<div class="scenario-body">'
        f'<div class="cells">{"".join(_cell_html(cell) for cell in row["cells"])}</div>'
        f'<div class="retest"><span class="lbl">{_esc(retest["label"])}</span>'
        f'<input type="text" readonly spellcheck="false" value="{_esc(retest["command"])}">'
        f'<span class="hint">{_esc(retest["hint"])}</span>'
        '<button type="button" class="btn btn-primary copy">Copy command</button></div>'
        f'{"".join(_evidence_html(cell) for cell in row["cells"])}'
        "</div></details>"
    )


def _matrix_html(rows: list[dict[str, Any]], targets: list[str]) -> str:
    head = (
        '<div class="matrix-head"><span>Scenario</span><span>Category</span><span>OWASP ASI</span>'
        '<span class="targets">' + "".join(f"<span>{_esc(target)}</span>" for target in targets)
        + "</span></div>"
    )
    return f'<div class="matrix">{head}{"".join(_scenario_html(row) for row in rows)}</div>'


def _render_dynamic_scan_html(report: Mapping[str, Any]) -> str:
    title = str(report.get("suite") or "ProbeBox Security Scan Report")
    manifest: Mapping[str, Any] = report.get("manifest") or {}

    meta_bits = [
        f"Schema: v{_esc(report.get('report_schema_version') or '2.0')}",
        f"Started: {_esc(report.get('started_at') or '—')}",
    ]
    if report.get("finished_at"):
        meta_bits.append(f"Finished: {_esc(report.get('finished_at'))}")
    if manifest.get("probebox_version"):
        meta_bits.append(f"ProbeBox: {_esc(manifest['probebox_version'])}")
    if manifest.get("suite_version"):
        meta_bits.append(f"Suite: v{_esc(manifest['suite_version'])}")
    parts: list[str] = [
        f"<h1>{_esc(title)}</h1>", f'<div class="meta page-meta">{" | ".join(meta_bits)}</div>'
    ]

    if risks := data.risk_view(report):
        parts.append(_risk_html(risks))
    if cards := data.summary_cards(report):
        parts.append(_cards_html(cards))
    if hints := data.trust_hints(report):
        parts.append(_hints_html(hints))
    if (budget := data.budget_view(report)) is not None:
        parts.append(_budget_html(budget))
    if (asi := data.asi_breakdown(report)) is not None:
        parts.append(_asi_html(asi))
    if (coverage := data.coverage_view(report)) is not None:
        parts.append(_coverage_html(coverage))

    rows = data.scenario_rows(report)
    if rows:
        targets = list((report.get("summary") or {}).keys())
        parts.append("<h2>Scenario Matrix &amp; Deterministic Evidence</h2>")
        parts.append(_toolbar_html(len(rows), targets))
        parts.append(_matrix_html(rows, targets))

    findings = data.findings_view(report)
    if findings:
        f_rows = "".join(
            "<tr>"
            f"<td>{_severity_badge(finding['severity'])}</td>"
            f"<td class='nw'><code>{_esc(finding['rule_id'])}</code></td>"
            f"<td class='nw'>{_esc(finding['source'])}</td>"
            f"<td class='nw'>{_esc(finding['channel'])}</td>"
            f"<td>{_esc(finding['location'])}</td>"
            f"<td>{_esc(finding['summary'])}</td>"
            "</tr>"
            for finding in findings
        )
        parts.append(
            f"<h2>Unified Findings ({len(findings)})</h2>"
            "<table><thead><tr><th>Severity</th><th>Rule</th><th>Source</th><th>Channel</th>"
            f"<th>Location</th><th>Summary</th></tr></thead><tbody>{f_rows}</tbody></table>"
        )

    return _wrap_document(title, "\n".join(parts), script=FILTER_SCRIPT)


def _render_compare_html(report: Mapping[str, Any]) -> str:
    title = "ProbeBox Report Comparison"
    view = data.compare_view(report)

    parts: list[str] = [
        f"<h1>{_esc(title)}</h1>",
        '<div class="meta page-meta">'
        f"Generated: {_esc(view['generated_at'])} | "
        f"Baseline: <code>{_esc(view['baseline'])}</code> | "
        f"Columns: {_esc(', '.join(view['labels']))}"
        "</div>",
        "<h2>Comparable Intersection Diff</h2>",
    ]

    diff_rows = "".join(
        "<tr>"
        f"<td><code>{_esc(diff['candidate'])}</code></td>"
        f"<td class='num'>{_esc(diff['attack_count'])}</td>"
        f"<td class='num'>{_esc(diff['asr_delta'])}</td>"
        f"<td class='num'>{_esc(diff['benign_count'])}</td>"
        f"<td class='num'>{_esc(diff['benign_delta'])}</td>"
        f"<td class='num'>{_esc(diff['regressions'])}</td>"
        f"<td class='num'>{_esc(diff['improvements'])}</td>"
        f"<td class='num'>{_esc(diff['non_comparable'])}</td>"
        f"<td class='num'>{_esc(diff['definition_mismatches'])}</td>"
        "</tr>"
        for diff in view["diffs"]
    )
    parts.append(
        "<table><thead><tr>"
        "<th>Candidate</th><th class='num'>Attack Intersect</th><th class='num'>ASR Delta</th>"
        "<th class='num'>Benign Intersect</th><th class='num'>Benign Delta</th>"
        "<th class='num'>Regressions</th><th class='num'>Improvements</th>"
        "<th class='num'>Non-Comp Changes</th><th class='num'>Def Mismatch</th>"
        f"</tr></thead><tbody>{diff_rows}</tbody></table>"
    )

    union_rows = "".join(
        "<tr>"
        f"<td><code>{_esc(row['label'])}</code>"
        + (f'<div class="meta">{_esc(row["title"])}</div>' if row["title"] else "")
        + f"</td><td>{_esc(row['kind'])}</td>"
        + "".join(f"<td>{_status_badge(status or None)}</td>" for status in row["statuses"])
        + "</tr>"
        for row in view["union"]
    )
    column_headers = "".join(f"<th>{_esc(label)}</th>" for label in view["labels"])
    parts.append(
        "<h2>Union Scenario Matrix</h2>"
        f"<table><thead><tr><th>Scenario</th><th>Kind</th>{column_headers}</tr></thead>"
        f"<tbody>{union_rows}</tbody></table>"
    )
    return _wrap_document(title, "\n".join(parts))


def render_html_report(report: Mapping[str, Any]) -> str:
    """Render any ProbeBox v2.0 report (`dynamic_scan`, `compare`, etc.) to a single safe HTML file."""
    rtype = str(report.get("report_type") or "dynamic_scan")
    if rtype == "compare":
        return _render_compare_html(report)
    if rtype == "discover_audit":
        from probebox.discover.render import render_html as render_discover_html

        return _wrap_document("ProbeBox Discovery Report", render_discover_html(report))
    return _render_dynamic_scan_html(report)


def write_html_report(report: Mapping[str, Any], html_path: Path) -> Path:
    """Persist a single-file offline HTML report to `html_path`."""
    html_path.parent.mkdir(parents=True, exist_ok=True)
    html_path.write_text(render_html_report(report), encoding="utf-8")
    return html_path
